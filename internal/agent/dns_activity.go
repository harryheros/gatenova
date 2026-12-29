package agent

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
)

const (
	maxTrackedIPs       = 4096
	dnsClientsPageLimit = 1024
)

// DNSBlockedDomain is one blocked domain count for a single LAN device, kept
// strictly in memory.
type DNSBlockedDomain struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// DeviceDNSActivity is the per-device DNS activity summary returned by
// GET /v1/devices/dns. All counters and blocked domains live strictly in RAM
// and are reset on resolver restart, lease reassignment, or ambiguous IP
// ownership so a previous device's activity is never attributed to a new one.
type DeviceDNSActivity struct {
	Available        bool               `json:"available"`
	Reason           string             `json:"reason,omitempty"`
	FilteringEnabled bool               `json:"filtering_enabled"`
	ClientIP         string             `json:"client_ip,omitempty"`
	Group            string             `json:"group,omitempty"`
	Since            time.Time          `json:"since,omitzero"`
	LastSeen         time.Time          `json:"last_seen,omitzero"`
	Queries          int64              `json:"queries"`
	Blocked          int64              `json:"blocked"`
	BlockedCNAME     int64              `json:"blocked_cname"`
	BlockedGroup     int64              `json:"blocked_group"`
	TopBlocked       []DNSBlockedDomain `json:"top_blocked"`
	PartialCoverage  bool               `json:"partial_coverage"`
	Notes            []string           `json:"notes"`
}

type ipAttribution struct {
	lan        string
	mac        string
	leaseEnd   int64
	since      time.Time
	lastSeen   time.Time
	queries    int64
	blocked    int64
	cname      int64
	group      int64
	topBlocked map[string]int64
	ambiguous  bool
}

type dnsActivityTracker struct {
	mu              sync.Mutex
	agentStart      time.Time
	bootstrapped    bool
	resolverStarted time.Time
	owners          map[string]ipAttribution
}

func newDNSActivityTracker() *dnsActivityTracker {
	return newDNSActivityTrackerAt(time.Now())
}

func newDNSActivityTrackerAt(start time.Time) *dnsActivityTracker {
	return &dnsActivityTracker{agentStart: start, owners: map[string]ipAttribution{}}
}

func snapshotTopBlocked(list []dnsnovaDomainCount) map[string]int64 {
	if len(list) == 0 {
		return nil
	}
	m := make(map[string]int64, len(list))
	for _, d := range list {
		if d.Name != "" && d.Count > 0 {
			m[d.Name] = d.Count
		}
	}
	return m
}

func ipInLAN(cfg *config.Config, lanID, ipStr string) bool {
	if cfg == nil || lanID == "" || ipStr == "" {
		return false
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil || !addr.Is4() {
		return false
	}
	l := cfg.FindLAN(lanID)
	if l == nil {
		return false
	}
	pfx, err := netip.ParsePrefix(l.Address)
	return err == nil && pfx.Addr().Is4() && pfx.Contains(addr)
}

func indexRawIPv4Clients(clients *dnsnovaClientsResponse) (map[string]dnsnovaClientRecord, bool) {
	out := map[string]dnsnovaClientRecord{}
	if clients == nil || !clients.On {
		return out, false
	}
	truncated := len(clients.Clients) >= dnsClientsPageLimit
	for _, c := range clients.Clients {
		// DNSNova counts IPv6 clients per /64 prefix; never attribute a shared
		// prefix bucket to a single device.
		addr, err := netip.ParseAddr(strings.TrimSpace(c.Client))
		if err != nil || !addr.Is4() {
			continue
		}
		out[addr.String()] = c
	}
	return out, truncated
}

// liveIPv4Neighbors returns live (non-offline) IPv4 -> []MAC mappings on
// configured LAN interfaces so ARP/static-lease conflicts cannot slip past
// Devices()'s scalar IP field.
func liveIPv4Neighbors(sys System, cfg *config.Config) map[string][]string {
	if sys == nil || sys.DryRun() || cfg == nil {
		return nil
	}
	out, err := sys.Run("ip", "-j", "-s", "neigh", "show")
	if err != nil {
		return nil
	}
	lanIf := map[string]bool{}
	for i := range cfg.LANs {
		lanIf[cfg.LANs[i].IfName()] = true
	}
	res := map[string][]string{}
	for _, n := range parseNeighbors(out) {
		if !n.IP.Is4() || !lanIf[n.Dev] || n.state() == DeviceOffline {
			continue
		}
		ip := n.IP.String()
		if !slices.Contains(res[ip], n.MAC) {
			res[ip] = append(res[ip], n.MAC)
		}
	}
	return res
}

func (t *dnsActivityTracker) observeLocked(now time.Time, cfg *config.Config, devs []Device, neighMACs map[string][]string, resolverStarted time.Time, rawByIP map[string]dnsnovaClientRecord, truncated bool) {
	if !resolverStarted.IsZero() && !resolverStarted.Equal(t.resolverStarted) {
		t.owners = map[string]ipAttribution{}
		t.resolverStarted = resolverStarted
		t.bootstrapped = false
	}

	byIP := map[string][]Device{}
	for _, d := range devs {
		if !ipInLAN(cfg, d.LAN, d.IP) {
			continue
		}
		ip := netip.MustParseAddr(d.IP).String()
		byIP[ip] = append(byIP[ip], d)
	}

	// Retain previously seen IPs that are temporarily unowned (e.g. between
	// lease expiry and reassignment) with their latest raw counters snapshotted
	// so the next device to claim that IP starts clean. Never overwrite a saved
	// baseline with a zero struct when rawByIP does not contain the IP.
	for ip, prev := range t.owners {
		if _, active := byIP[ip]; active {
			continue
		}
		raw, hasRaw := rawByIP[ip]
		if prev.mac != "" || prev.ambiguous {
			prev.mac = ""
			prev.lan = ""
			prev.leaseEnd = 0
			prev.ambiguous = false
			prev.since = now
			prev.lastSeen = now
		}
		if hasRaw {
			prev.queries = raw.Queries
			prev.blocked = raw.Blocked
			prev.cname = raw.BlockedCNAME
			prev.group = raw.BlockedGroup
			prev.topBlocked = snapshotTopBlocked(raw.TopBlocked)
		}
		t.owners[ip] = prev
	}

	// Determine whether pre-existing resolver counters may predate our first
	// observation (e.g. novad restarted while dnsnova kept running, or after
	// initial bootstrap a new IP appears that already has resolver history).
	predatesAgent := !t.agentStart.IsZero() && !resolverStarted.IsZero() && resolverStarted.Before(t.agentStart.Add(-5*time.Second))

	for ip, list := range byIP {
		raw, hasRaw := rawByIP[ip]
		// Check for duplicate owners in Devices() OR conflicting live ARP neighbor MACs.
		conflict := len(list) > 1
		if !conflict && len(neighMACs[ip]) > 0 {
			wantMAC := strings.ToLower(list[0].MAC)
			for _, nm := range neighMACs[ip] {
				if nm != wantMAC {
					conflict = true
					break
				}
			}
		}
		if conflict {
			prev := t.owners[ip]
			prev.mac = ""
			prev.lan = ""
			prev.since = now
			prev.lastSeen = now
			prev.ambiguous = true
			if hasRaw {
				prev.queries = raw.Queries
				prev.blocked = raw.Blocked
				prev.cname = raw.BlockedCNAME
				prev.group = raw.BlockedGroup
				prev.topBlocked = snapshotTopBlocked(raw.TopBlocked)
			}
			t.owners[ip] = prev
			continue
		}

		d := list[0]
		mac := strings.ToLower(d.MAC)
		prev, existed := t.owners[ip]
		switch {
		case !existed:
			if (t.bootstrapped || predatesAgent) && hasRaw && (raw.Queries > 0 || raw.Blocked > 0) {
				// Pre-existing resolver traffic cannot be safely credited to a
				// newly observed device: baseline at current raw counts.
				t.owners[ip] = ipAttribution{
					lan:        d.LAN,
					mac:        mac,
					leaseEnd:   d.LeaseEnd,
					since:      now,
					lastSeen:   now,
					queries:    raw.Queries,
					blocked:    raw.Blocked,
					cname:      raw.BlockedCNAME,
					group:      raw.BlockedGroup,
					topBlocked: snapshotTopBlocked(raw.TopBlocked),
				}
			} else {
				since := resolverStarted
				if since.IsZero() {
					since = now
				}
				t.owners[ip] = ipAttribution{
					lan:      d.LAN,
					mac:      mac,
					leaseEnd: d.LeaseEnd,
					since:    since,
					lastSeen: now,
				}
			}
		case prev.ambiguous || prev.mac != mac || prev.lan != d.LAN:
			// Ownership changed (lease reassignment, device merge/split, or
			// claim after an unowned gap). If the client list was truncated and
			// this IP is missing from rawByIP, refuse attribution rather than
			// zeroing the baseline.
			if !hasRaw && truncated {
				prev.ambiguous = true
				prev.since = now
				prev.lastSeen = now
				t.owners[ip] = prev
				continue
			}
			next := ipAttribution{
				lan:      d.LAN,
				mac:      mac,
				leaseEnd: d.LeaseEnd,
				since:    now,
				lastSeen: now,
			}
			if hasRaw {
				next.queries = raw.Queries
				next.blocked = raw.Blocked
				next.cname = raw.BlockedCNAME
				next.group = raw.BlockedGroup
				next.topBlocked = snapshotTopBlocked(raw.TopBlocked)
			} else {
				// Preserve any previously captured unowned baseline rather than zeroing.
				next.queries = prev.queries
				next.blocked = prev.blocked
				next.cname = prev.cname
				next.group = prev.group
				next.topBlocked = prev.topBlocked
			}
			t.owners[ip] = next
		default:
			if hasRaw && (raw.Queries < prev.queries || raw.Blocked < prev.blocked) {
				// Rolling 24h window decay OR in-place stats clear: re-baseline
				// to raw (which is 0 on a true clear, and preserves the exact
				// remaining prior-owner counts on rolling decay so old counts
				// can NEVER leak into the new device).
				prev.since = now
				prev.queries = raw.Queries
				prev.blocked = raw.Blocked
				prev.cname = raw.BlockedCNAME
				prev.group = raw.BlockedGroup
				prev.topBlocked = snapshotTopBlocked(raw.TopBlocked)
			}
			prev.leaseEnd = d.LeaseEnd
			prev.lastSeen = now
			t.owners[ip] = prev
		}
	}

	t.bootstrapped = true

	// Keep the tracker bounded in RAM: evict oldest unowned entries that are
	// already absent from DNSNova's active client table first.
	if len(t.owners) > maxTrackedIPs {
		type candidate struct {
			ip       string
			inRaw    bool
			lastSeen time.Time
		}
		var unowned []candidate
		for ip, rec := range t.owners {
			if rec.mac == "" {
				_, inRaw := rawByIP[ip]
				unowned = append(unowned, candidate{ip: ip, inRaw: inRaw, lastSeen: rec.lastSeen})
			}
		}
		sort.Slice(unowned, func(i, j int) bool {
			if unowned[i].inRaw != unowned[j].inRaw {
				return !unowned[i].inRaw // absent from DNSNova first
			}
			return unowned[i].lastSeen.Before(unowned[j].lastSeen)
		})
		for _, c := range unowned {
			if len(t.owners) <= maxTrackedIPs {
				break
			}
			delete(t.owners, c.ip)
		}
	}
}

// Observe refreshes the IP-to-device attribution table in memory.
func (t *dnsActivityTracker) Observe(now time.Time, cfg *config.Config, devs []Device, resolverStarted time.Time, clients *dnsnovaClientsResponse) {
	t.ObserveWithNeighbors(now, cfg, devs, nil, resolverStarted, clients)
}

// ObserveWithNeighbors refreshes attribution with live ARP neighbor cross-checks.
func (t *dnsActivityTracker) ObserveWithNeighbors(now time.Time, cfg *config.Config, devs []Device, neighMACs map[string][]string, resolverStarted time.Time, clients *dnsnovaClientsResponse) {
	if clients == nil || !clients.On || resolverStarted.IsZero() {
		return
	}
	rawByIP, truncated := indexRawIPv4Clients(clients)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.observeLocked(now, cfg, devs, neighMACs, resolverStarted, rawByIP, truncated)
}

// ForDevice returns the attributed DNS activity summary for a single device.
func (t *dnsActivityTracker) ForDevice(now time.Time, cfg *config.Config, devs []Device, mac, lan string, resolverStarted time.Time, clients *dnsnovaClientsResponse) DeviceDNSActivity {
	return t.ForDeviceWithNeighbors(now, cfg, devs, nil, mac, lan, resolverStarted, clients)
}

// ForDeviceWithNeighbors returns the attributed DNS activity summary with ARP conflict checks.
func (t *dnsActivityTracker) ForDeviceWithNeighbors(now time.Time, cfg *config.Config, devs []Device, neighMACs map[string][]string, mac, lan string, resolverStarted time.Time, clients *dnsnovaClientsResponse) DeviceDNSActivity {
	res := DeviceDNSActivity{
		FilteringEnabled: cfg != nil && cfg.DNS.Filter.Enabled,
		TopBlocked:       []DNSBlockedDomain{},
		Notes:            []string{},
	}

	wantMAC := strings.ToLower(strings.TrimSpace(mac))
	var dev *Device
	for i := range devs {
		if strings.ToLower(devs[i].MAC) != wantMAC {
			continue
		}
		if lan != "" && devs[i].LAN != lan {
			continue
		}
		dev = &devs[i]
		break
	}
	if dev == nil {
		res.Reason = "Device not found on the current network."
		return res
	}

	lanCfg := cfg.FindLAN(dev.LAN)
	addCoverageNotes := func(queries int64) {
		if len(dev.IPv6) > 0 || (lanCfg != nil && lanCfg.IPv6.Enabled) {
			res.PartialCoverage = true
			res.Notes = append(res.Notes, "IPv6 DNS queries are grouped per /64 prefix and cannot be attributed to a single device.")
		}
		if lanCfg != nil && len(lanCfg.DHCP.DNS) > 0 {
			res.PartialCoverage = true
			res.Notes = append(res.Notes, "This network distributes custom DHCP DNS servers, so this device may bypass GateNova DNS.")
		} else if queries == 0 && dev.Online && (dev.Today.RX+dev.Today.TX > 0) {
			res.PartialCoverage = true
			res.Notes = append(res.Notes, "No queries recorded by GateNova yet. Devices using external or browser-encrypted DNS bypass GateNova.")
		}
	}

	// Never mutate or corrupt baselines when DNSNova status/clients are unavailable.
	if clients == nil || !clients.On || resolverStarted.IsZero() {
		res.Reason = "Per-device DNS statistics are not currently available from the local resolver."
		addCoverageNotes(0)
		return res
	}

	rawByIP, truncated := indexRawIPv4Clients(clients)
	t.mu.Lock()
	t.observeLocked(now, cfg, devs, neighMACs, resolverStarted, rawByIP, truncated)
	if !ipInLAN(cfg, dev.LAN, dev.IP) {
		t.mu.Unlock()
		res.Reason = "This device does not currently have an active IPv4 address on its network."
		addCoverageNotes(0)
		return res
	}
	ip := netip.MustParseAddr(dev.IP).String()
	res.ClientIP = ip
	owner, ok := t.owners[ip]
	t.mu.Unlock()

	if !ok || owner.ambiguous || owner.mac != wantMAC || owner.lan != dev.LAN {
		res.Reason = "Multiple devices currently share this IPv4 address, so DNS activity cannot be safely attributed."
		addCoverageNotes(0)
		return res
	}

	res.Available = true
	res.Since = owner.since

	raw, hasRaw := rawByIP[ip]
	if hasRaw && !raw.LastSeen.IsZero() {
		res.Group = raw.Group
		// If this IP carries a baseline from a prior owner, require LastSeen to
		// be strictly after owner.since so pre-reassignment traffic is never attributed.
		hasPriorBaseline := owner.queries > 0 || owner.blocked > 0
		freshEnough := !hasPriorBaseline && !raw.LastSeen.Before(owner.since) || raw.LastSeen.After(owner.since)
		if owner.since.IsZero() || freshEnough {
			res.Queries = max(int64(0), raw.Queries-owner.queries)
			res.Blocked = max(int64(0), raw.Blocked-owner.blocked)
			res.BlockedCNAME = max(int64(0), raw.BlockedCNAME-owner.cname)
			res.BlockedGroup = max(int64(0), raw.BlockedGroup-owner.group)
			if res.Queries > 0 {
				res.LastSeen = raw.LastSeen
			}
			// Only emit TopBlocked when this device itself has new blocked queries.
			// If a previous owner of this IP also had blocked queries (owner.blocked > 0),
			// DNSNova's truncated top-N list cannot prove whether a newly promoted
			// entry belonged to the old owner, so suppress TopBlocked safely.
			if res.Blocked > 0 && owner.blocked == 0 {
				for _, tb := range raw.TopBlocked {
					if tb.Name == "" || tb.Count <= 0 {
						continue
					}
					delta := min(res.Blocked, tb.Count-owner.topBlocked[tb.Name])
					if delta > 0 {
						res.TopBlocked = append(res.TopBlocked, DNSBlockedDomain{Name: tb.Name, Count: delta})
					}
				}
				sort.Slice(res.TopBlocked, func(i, j int) bool {
					if res.TopBlocked[i].Count != res.TopBlocked[j].Count {
						return res.TopBlocked[i].Count > res.TopBlocked[j].Count
					}
					return res.TopBlocked[i].Name < res.TopBlocked[j].Name
				})
			} else if res.Blocked > 0 && owner.blocked > 0 {
				res.Notes = append(res.Notes, "Top blocked domains are hidden until the next resolver restart because this IP address previously belonged to another device.")
			}
		}
	}
	addCoverageNotes(res.Queries)
	return res
}

func (a *Agent) observeDNSActivity(cfg *config.Config, devs []Device) {
	if a.sys.DryRun() || cfg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, err := a.dnsNova.client.Status(ctx)
	if err != nil || st.Started.IsZero() {
		return
	}
	clients, err := a.dnsNova.client.Clients(ctx, dnsClientsPageLimit)
	if err != nil || clients == nil || !clients.On {
		return
	}
	neigh := liveIPv4Neighbors(a.sys, cfg)
	a.dnsActivity.ObserveWithNeighbors(time.Now(), cfg, devs, neigh, st.Started, clients)
}

// DeviceDNSActivity returns the RAM-only attributed DNS activity summary for a
// single LAN device.
func (a *Agent) DeviceDNSActivity(mac, lan string) DeviceDNSActivity {
	a.mu.Lock()
	cfg := a.running
	a.mu.Unlock()
	if cfg == nil {
		return DeviceDNSActivity{Reason: "Configuration is not loaded yet.", TopBlocked: []DNSBlockedDomain{}, Notes: []string{}}
	}
	if _, err := net.ParseMAC(mac); err != nil {
		return DeviceDNSActivity{Reason: "Invalid MAC address.", TopBlocked: []DNSBlockedDomain{}, Notes: []string{}}
	}
	devs := a.DevicesWithUsage()
	if a.sys.DryRun() {
		return a.demoDNSActivity(cfg, devs, mac, lan)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, err := a.dnsNova.client.Status(ctx)
	if err != nil || st.Started.IsZero() {
		return a.dnsActivity.ForDeviceWithNeighbors(time.Now(), cfg, devs, nil, mac, lan, time.Time{}, nil)
	}
	clients, err := a.dnsNova.client.Clients(ctx, dnsClientsPageLimit)
	if err != nil {
		clients = nil
	}
	neigh := liveIPv4Neighbors(a.sys, cfg)
	return a.dnsActivity.ForDeviceWithNeighbors(time.Now(), cfg, devs, neigh, mac, lan, st.Started, clients)
}

func (a *Agent) demoDNSActivity(cfg *config.Config, devs []Device, mac, lan string) DeviceDNSActivity {
	want := strings.ToLower(mac)
	now := time.Now()
	clients := &dnsnovaClientsResponse{On: true}
	for i, d := range devs {
		if d.IP == "" {
			continue
		}
		q := int64(40 + i*27)
		b := int64(0)
		var top []dnsnovaDomainCount
		if cfg.DNS.Filter.Enabled {
			b = int64(3 + i*2)
			top = []dnsnovaDomainCount{
				{Name: "metrics.ads.example", Count: int64(2 + i)},
				{Name: "telemetry.tracker.example", Count: int64(1 + i/2)},
			}
		}
		clients.Clients = append(clients.Clients, dnsnovaClientRecord{
			Client:       d.IP,
			Queries:      q,
			Blocked:      b,
			BlockedCNAME: b / 3,
			LastSeen:     now.Add(-time.Duration(i+1) * time.Minute),
			TopBlocked:   top,
		})
	}
	return a.dnsActivity.ForDevice(now, cfg, devs, want, lan, a.bootTime, clients)
}
