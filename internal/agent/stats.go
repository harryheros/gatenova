package agent

import (
	"bufio"
	"encoding/json"
	"math"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/gen"
	"gatenova/internal/oui"
)

// TrafficPoint is internet traffic (sum of all WANs) in bits per second.
type TrafficPoint struct {
	T  int64   `json:"t"` // unix seconds
	Rx float64 `json:"rx"`
	Tx float64 `json:"tx"`
}

type counters struct{ rx, tx uint64 }

// Stats samples interface counters once a second. It keeps a 5-minute
// window at 1 s resolution and 24 hours at 1 min resolution, in memory.
type Stats struct {
	dry bool
	mu  sync.Mutex

	last    map[string]counters
	lastAt  time.Time
	rates   map[string][2]float64 // ifname -> rx, tx bps
	sec     []TrafficPoint
	min     []TrafficPoint
	minAcc  TrafficPoint
	minN    int
	cpuPrev [2]uint64
	cpuPct  float64
	sim     map[string]*simIf
	blocked uint64
}

func NewStats(dry bool) *Stats {
	return &Stats{dry: dry, last: map[string]counters{}, rates: map[string][2]float64{}, sim: map[string]*simIf{}}
}

func (s *Stats) Run(a *Agent) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for range t.C {
		a.mu.Lock()
		cfg := a.running
		a.mu.Unlock()
		s.sample(cfg)
	}
}

func (s *Stats) sample(cfg *config.Config) {
	now := time.Now()
	var ifs, wanIfs []string
	for _, w := range cfg.EnabledWANs() {
		ifs = append(ifs, w.IfName())
		wanIfs = append(wanIfs, w.IfName())
	}
	for i := range cfg.LANs {
		ifs = append(ifs, cfg.LANs[i].IfName())
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	dt := now.Sub(s.lastAt).Seconds()
	rates := map[string][2]float64{}
	for _, name := range ifs {
		var c counters
		if s.dry {
			c = s.simulate(name, now, contains(wanIfs, name))
		} else {
			c = counters{rx: readUint("/sys/class/net/" + name + "/statistics/rx_bytes"), tx: readUint("/sys/class/net/" + name + "/statistics/tx_bytes")}
		}
		if p, ok := s.last[name]; ok && dt > 0 && c.rx >= p.rx && c.tx >= p.tx {
			rates[name] = [2]float64{float64(c.rx-p.rx) * 8 / dt, float64(c.tx-p.tx) * 8 / dt}
		}
		s.last[name] = c
	}
	s.lastAt = now
	s.rates = rates

	var pt TrafficPoint
	pt.T = now.Unix()
	for _, w := range wanIfs {
		pt.Rx += rates[w][0]
		pt.Tx += rates[w][1]
	}
	s.sec = append(s.sec, pt)
	if len(s.sec) > 300 {
		s.sec = s.sec[len(s.sec)-300:]
	}
	s.minAcc.Rx += pt.Rx
	s.minAcc.Tx += pt.Tx
	s.minN++
	if s.minN >= 60 {
		s.min = append(s.min, TrafficPoint{T: pt.T, Rx: s.minAcc.Rx / float64(s.minN), Tx: s.minAcc.Tx / float64(s.minN)})
		if len(s.min) > 1440 {
			s.min = s.min[len(s.min)-1440:]
		}
		s.minAcc, s.minN = TrafficPoint{}, 0
	}
	s.cpuPct = s.cpu()
}

func (s *Stats) Rates() map[string][2]float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string][2]float64, len(s.rates))
	for k, v := range s.rates {
		out[k] = v
	}
	return out
}

// Traffic returns points for a window: "1m", "5m" (1 s points), "1h",
// "24h" (1 min points).
func (s *Stats) Traffic(window string) []TrafficPoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	pick := func(src []TrafficPoint, n int) []TrafficPoint {
		if len(src) > n {
			src = src[len(src)-n:]
		}
		return append([]TrafficPoint{}, src...)
	}
	switch window {
	case "1m":
		return pick(s.sec, 60)
	case "1h":
		return pick(s.min, 60)
	case "24h":
		return pick(s.min, 1440)
	default:
		return pick(s.sec, 300)
	}
}

func (s *Stats) CPU() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cpuPct
}

func (s *Stats) cpu() float64 {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 5 {
		return 0
	}
	var total, idle uint64
	for i, v := range fields[1:] {
		n, _ := strconv.ParseUint(v, 10, 64)
		total += n
		if i == 3 || i == 4 {
			idle += n
		}
	}
	dt, di := total-s.cpuPrev[0], idle-s.cpuPrev[1]
	s.cpuPrev = [2]uint64{total, idle}
	if dt == 0 {
		return 0
	}
	return math.Round(float64(dt-di)*1000/float64(dt)) / 10
}

// simIf generates plausible traffic in dry-run mode so the UI has
// something to draw.
type simIf struct {
	c     counters
	phase float64
	scale float64
}

func (s *Stats) simulate(name string, now time.Time, wan bool) counters {
	si := s.sim[name]
	if si == nil {
		si = &simIf{phase: rand.Float64() * 10, scale: 1}
		if !wan {
			si.scale = 0.9
		}
		if len(s.sim) > 0 && wan {
			si.scale = 0.15
		}
		s.sim[name] = si
	}
	t := float64(now.UnixMilli())/1000 + si.phase
	down := (55 + 30*math.Sin(t/9) + 20*math.Sin(t/3.7) + 15*rand.Float64()) * 1e6 / 8 * si.scale
	up := (14 + 8*math.Sin(t/7) + 6*rand.Float64()) * 1e6 / 8 * si.scale
	si.c.rx += uint64(math.Max(down, 0))
	si.c.tx += uint64(math.Max(up, 0))
	return si.c
}

// SystemInfo is the dashboard's system card.
type SystemInfo struct {
	Hostname     string  `json:"hostname"`
	Version      string  `json:"version"`
	UptimeSec    int64   `json:"uptime_sec"`
	CPUPct       float64 `json:"cpu_pct"`
	CPUs         int     `json:"cpus"`
	MemTotal     uint64  `json:"mem_total"`
	MemUsed      uint64  `json:"mem_used"`
	Load1        float64 `json:"load1"`
	TempC        float64 `json:"temp_c"`
	Conntrack    uint64  `json:"conntrack"`
	ConntrackMax uint64  `json:"conntrack_max"`
	Kernel       string  `json:"kernel"`
	DryRun       bool    `json:"dry_run"`
}

func (s *Stats) System(cfg *config.Config, version string) SystemInfo {
	si := SystemInfo{Hostname: cfg.System.Hostname, Version: version, CPUs: numCPU(), CPUPct: s.CPU(), DryRun: s.dry}
	if up := readTrim("/proc/uptime"); up != "" {
		f, _ := strconv.ParseFloat(strings.Fields(up)[0], 64)
		si.UptimeSec = int64(f)
	}
	mem := map[string]uint64{}
	if f, err := os.Open("/proc/meminfo"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) >= 2 {
				n, _ := strconv.ParseUint(fs[1], 10, 64)
				mem[strings.TrimSuffix(fs[0], ":")] = n * 1024
			}
		}
		f.Close()
	}
	si.MemTotal = mem["MemTotal"]
	if mem["MemTotal"] >= mem["MemAvailable"] {
		si.MemUsed = mem["MemTotal"] - mem["MemAvailable"]
	}
	if la := readTrim("/proc/loadavg"); la != "" {
		si.Load1, _ = strconv.ParseFloat(strings.Fields(la)[0], 64)
	}
	for i := 0; i < 16; i++ {
		t := float64(readUint("/sys/class/thermal/thermal_zone"+strconv.Itoa(i)+"/temp")) / 1000
		if t > si.TempC && t <= 150 {
			si.TempC = t
		}
	}
	si.Conntrack = readUint("/proc/sys/net/netfilter/nf_conntrack_count")
	si.ConntrackMax = readUint("/proc/sys/net/netfilter/nf_conntrack_max")
	si.Kernel = readTrim("/proc/sys/kernel/osrelease")
	return si
}

var reRuleCounter = regexp.MustCompile(`counter packets (\d+) bytes (\d+).*comment "([^"]+)"`)

// RuleCounter holds matched packet and byte counts for one firewall rule or
// guard category.
type RuleCounter struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// FirewallStats reports live hit counters per rule, per port forward,
// per built-in system policy, and for WAN guard and default-drop totals.
type FirewallStats struct {
	Rules       map[string]RuleCounter `json:"rules"`
	Forwards    map[string]RuleCounter `json:"forwards"`
	System      map[string]RuleCounter `json:"system"`
	WanGuard    RuleCounter            `json:"wan_guard"`
	DefaultDrop RuleCounter            `json:"default_drop"`
	// Schedules: whether each scheduled rule applies now.
	Schedules map[string]bool `json:"schedules,omitempty"`
}

func parseFirewallStats(out string) FirewallStats {
	st := FirewallStats{
		Rules:    map[string]RuleCounter{},
		Forwards: map[string]RuleCounter{},
		System:   map[string]RuleCounter{},
	}
	add := func(m map[string]RuleCounter, k string, pkts, b uint64) {
		cur := m[k]
		cur.Packets += pkts
		cur.Bytes += b
		m[k] = cur
	}
	for _, line := range strings.Split(out, "\n") {
		m := reRuleCounter.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		pkts, _ := strconv.ParseUint(m[1], 10, 64)
		b, _ := strconv.ParseUint(m[2], 10, 64)
		comment := m[3]
		switch {
		case strings.HasPrefix(comment, "rule:"):
			add(st.Rules, strings.TrimPrefix(comment, "rule:"), pkts, b)
		case strings.HasPrefix(comment, "forward:"):
			add(st.Forwards, strings.TrimPrefix(comment, "forward:"), pkts, b)
		case comment == "default-drop":
			st.DefaultDrop.Packets += pkts
			st.DefaultDrop.Bytes += b
		case strings.HasPrefix(comment, "default-drop:"):
			id := strings.TrimPrefix(comment, "default-drop:")
			add(st.System, "default-drop:"+id, pkts, b)
			st.DefaultDrop.Packets += pkts
			st.DefaultDrop.Bytes += b
		case comment == "management only from allowed LANs":
			add(st.System, "mgmt-blocked", pkts, b)
			st.DefaultDrop.Packets += pkts
			st.DefaultDrop.Bytes += b
		case comment == "quarantined":
			add(st.System, "quarantined", pkts, b)
			st.DefaultDrop.Packets += pkts
			st.DefaultDrop.Bytes += b
		case comment == "threat-feed:in" || comment == "threat-feed:out":
			add(st.System, "threat-feed", pkts, b)
			st.DefaultDrop.Packets += pkts
			st.DefaultDrop.Bytes += b
		case comment == "country:in" || comment == "country:out":
			add(st.System, "country", pkts, b)
			st.DefaultDrop.Packets += pkts
			st.DefaultDrop.Bytes += b
		case comment == "anti-lockout":
			add(st.System, "anti-lockout", pkts, b)
		case strings.HasPrefix(comment, "essential:"):
			add(st.System, "essential", pkts, b)
		case strings.HasPrefix(comment, "policy:guest-isolated:"):
			id := strings.TrimPrefix(comment, "policy:guest-isolated:")
			add(st.System, "guest-iso:"+id, pkts, b)
			st.DefaultDrop.Packets += pkts
			st.DefaultDrop.Bytes += b
		case strings.HasPrefix(comment, "policy:trusted:"):
			add(st.System, "policy:"+strings.TrimPrefix(comment, "policy:trusted:"), pkts, b)
		case strings.HasPrefix(comment, "policy:internet-only:"):
			add(st.System, "policy:"+strings.TrimPrefix(comment, "policy:internet-only:"), pkts, b)
		case strings.HasPrefix(comment, "spoofed:") ||
			comment == "reserved source address" ||
			comment == "IP options":
			add(st.System, "wan-guard-core", pkts, b)
			st.WanGuard.Packets += pkts
			st.WanGuard.Bytes += b
		case strings.HasPrefix(comment, "private source on "):
			id := strings.TrimPrefix(comment, "private source on ")
			add(st.System, "wan-private:"+id, pkts, b)
			st.WanGuard.Packets += pkts
			st.WanGuard.Bytes += b
		}
	}
	return st
}

// FirewallStats reads live per-rule and built-in guard counters.
func (s *Stats) FirewallStats(sys System, cfg *config.Config) FirewallStats {
	if sys.DryRun() {
		st := FirewallStats{
			Rules:    map[string]RuleCounter{},
			Forwards: map[string]RuleCounter{},
			System: map[string]RuleCounter{
				"anti-lockout":   {Packets: 2840, Bytes: 3_420_000},
				"essential":      {Packets: 19420, Bytes: 1_980_000},
				"wan-guard-core": {Packets: 312, Bytes: 22480},
				"threat-feed":    {Packets: 86, Bytes: 6020},
			},
			WanGuard:    RuleCounter{Packets: 428, Bytes: 31240},
			DefaultDrop: RuleCounter{Packets: 1180 + s.blocked, Bytes: (1180 + s.blocked) * 74},
		}
		for i, wn := range cfg.EnabledWANs() {
			if !wn.AllowPrivate {
				st.System["wan-private:"+wn.ID] = RuleCounter{Packets: uint64(116 / (i + 1)), Bytes: uint64(8760 / (i + 1))}
			}
			st.System["default-drop:"+wn.ID] = RuleCounter{Packets: uint64((1180 + s.blocked) / uint64(i+1)), Bytes: uint64(((1180 + s.blocked) * 74) / uint64(i+1))}
		}
		for i, l := range cfg.LANs {
			if l.Role == config.RoleTrusted || l.Role == config.RoleGuest || l.Role == config.RoleIoT {
				st.System["policy:"+l.ID] = RuleCounter{Packets: uint64(48200 / (i + 1)), Bytes: uint64(64_200_000 / (i + 1))}
			}
			if l.Role == config.RoleTrusted {
				st.System["guest-iso:"+l.ID] = RuleCounter{Packets: 14, Bytes: 840}
			} else {
				st.System["default-drop:"+l.ID] = RuleCounter{Packets: uint64(24 * (i + 1)), Bytes: uint64(1680 * (i + 1))}
			}
		}
		for i, r := range cfg.Firewall.Rules {
			if !r.Enabled {
				continue
			}
			p := uint64((i + 1) * 37)
			st.Rules[r.ID] = RuleCounter{Packets: p, Bytes: p * 420}
		}
		for i, pf := range cfg.PortForwards {
			if !pf.Enabled {
				continue
			}
			p := uint64((i + 1) * 184)
			st.Forwards[pf.ID] = RuleCounter{Packets: p, Bytes: p * 1280}
		}
		return st
	}
	// -t leaves out the elements of sets: the threat and country lists run
	// to hundreds of thousands of lines.
	out, err := sys.Run("nft", "-t", "list", "table", "inet", "gatenova")
	if err != nil {
		return FirewallStats{Rules: map[string]RuleCounter{}, Forwards: map[string]RuleCounter{}, System: map[string]RuleCounter{}}
	}
	return parseFirewallStats(out)
}

// ResetFirewallStats zeroes all rule counters in place without
// disrupting active connections.
func (s *Stats) ResetFirewallStats(sys System) error {
	if sys.DryRun() {
		s.mu.Lock()
		s.blocked = 0
		s.mu.Unlock()
		return nil
	}
	_, err := sys.Run("nft", "reset", "rules", "table", "inet", "gatenova")
	return err
}

// Blocked returns the packets dropped by built-in policies, WAN guard and
// the threat and country lists since the rules were last loaded.
func (s *Stats) Blocked(sys System) uint64 {
	if sys.DryRun() {
		s.mu.Lock()
		s.blocked += uint64(rand.Intn(4))
		v := s.blocked + 1180
		s.mu.Unlock()
		return v
	}
	out, err := sys.Run("nft", "-t", "list", "table", "inet", "gatenova")
	if err != nil {
		return 0
	}
	st := parseFirewallStats(out)
	return st.DefaultDrop.Packets + st.WanGuard.Packets
}

func readUint(p string) uint64 {
	n, _ := strconv.ParseUint(readTrim(p), 10, 64)
	return n
}

// Device is a LAN client.
type Device struct {
	MAC        string `json:"mac"`
	IP         string `json:"ip"`
	Hostname   string `json:"hostname"`
	CustomName string `json:"custom_name,omitempty"`
	Category   string `json:"category,omitempty"`
	Notes      string `json:"notes,omitempty"`
	Vendor     string `json:"vendor,omitempty"`
	LAN        string `json:"lan"`
	// IPv6 lists the device's IPv6 addresses (not link-local) seen in the
	// neighbor table.
	IPv6 []string `json:"ipv6"`
	// State is active (answered or sent traffic in the last minutes), idle
	// (still known to be there, quiet) or offline. Online is State !=
	// offline.
	State    string `json:"state"`
	Online   bool   `json:"online"`
	Static   bool   `json:"static"`
	LeaseEnd int64  `json:"lease_end,omitempty"`
	// Paused: the device's internet is paused, until PausedUntil (unix
	// seconds) or, when that is 0, until resumed.
	Paused      bool  `json:"paused,omitempty"`
	PausedUntil int64 `json:"paused_until,omitempty"`
	// FirstSeen: when GateNova first saw the device (unix seconds).
	FirstSeen int64 `json:"first_seen,omitempty"`
	// Internet traffic: bits per second now, bytes today and over 30 days.
	RxBps float64      `json:"rx_bps"`
	TxBps float64      `json:"tx_bps"`
	Today UsageCounter `json:"today"`
	Week  UsageCounter `json:"week"`
	Month UsageCounter `json:"month"`
}

// Devices merges DHCP leases, static mappings and the neighbor table.
func Devices(sys System, cfg *config.Config) []Device {
	if sys.DryRun() {
		return demoDevices(cfg)
	}
	type devKey struct{ lan, mac string }
	byKey := map[devKey]*Device{}
	order := []devKey{}
	normMAC := func(mac string) string {
		if parsed, err := net.ParseMAC(mac); err == nil {
			return parsed.String()
		}
		return strings.ToLower(mac)
	}
	get := func(lan, mac string) *Device {
		k := devKey{lan: lan, mac: normMAC(mac)}
		if d, ok := byKey[k]; ok {
			return d
		}
		d := &Device{MAC: k.mac, LAN: lan}
		byKey[k] = d
		order = append(order, k)
		return d
	}
	lanForIP := func(ipStr string) string {
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			return ""
		}
		for i := range cfg.LANs {
			if p, err := netip.ParsePrefix(cfg.LANs[i].Address); err == nil && p.Contains(addr) {
				return cfg.LANs[i].ID
			}
		}
		return ""
	}
	if b, err := sys.ReadFile(gen.LeaseFile); err == nil {
		nowSec := time.Now().Unix()
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 4 {
				continue
			}
			exp, _ := strconv.ParseInt(f[0], 10, 64)
			if exp > 0 && exp <= nowSec {
				continue
			}
			d := get(lanForIP(f[2]), f[1])
			d.IP = f[2]
			if f[3] != "*" {
				d.Hostname = f[3]
			}
			d.LeaseEnd = exp
		}
	}
	for i := range cfg.LANs {
		if cfg.LANs[i].DHCP.Relays() {
			continue // another server hands out its addresses; these leases are kept, not used
		}
		for _, sl := range cfg.LANs[i].DHCP.StaticLeases {
			d := get(cfg.LANs[i].ID, sl.MAC)
			d.IP, d.Static, d.LAN = sl.IP, true, cfg.LANs[i].ID
			if sl.Name != "" {
				d.Hostname = sl.Name
			}
		}
	}
	lanByIf := map[string]string{}
	for i := range cfg.LANs {
		lanByIf[cfg.LANs[i].IfName()] = cfg.LANs[i].ID
	}
	if out, err := sys.Run("ip", "-j", "-s", "neigh", "show"); err == nil {
		for _, n := range parseNeighbors(out) {
			lan, ok := lanByIf[n.Dev]
			if !ok {
				continue
			}
			d := get(lan, n.MAC)
			if n.IP.Is4() {
				if d.IP == "" {
					d.IP = n.IP.String()
				}
			} else if !n.IP.IsLinkLocalUnicast() && !slices.Contains(d.IPv6, n.IP.String()) {
				d.IPv6 = append(d.IPv6, n.IP.String())
			}
			if st := n.state(); deviceStateRank[st] > deviceStateRank[d.State] {
				d.State = st
			}
		}
	}
	dnsHostsByIP := map[string]string{}
	for _, h := range cfg.DNS.Hosts {
		if h.IP != "" && h.Name != "" {
			if _, exists := dnsHostsByIP[h.IP]; !exists {
				dnsHostsByIP[h.IP] = h.Name
			}
		}
	}
	out := []Device{}
	for _, k := range order {
		d := byKey[k]
		if d.Hostname == "" && d.IP != "" {
			if name, ok := dnsHostsByIP[d.IP]; ok {
				d.Hostname = name
			}
		}
		d.Vendor = oui.Lookup(d.MAC)
		if meta := cfg.FindDeviceMeta(d.MAC); meta != nil {
			d.CustomName = meta.Name
			d.Category = meta.Category
			d.Notes = meta.Notes
		}
		if d.State == "" {
			d.State = DeviceOffline
		}
		if d.IPv6 == nil {
			d.IPv6 = []string{}
		}
		d.Online = d.State != DeviceOffline
		out = append(out, *d)
	}
	return out
}

const (
	DeviceActive  = "active"
	DeviceIdle    = "idle"
	DeviceOffline = "offline"

	// A device the router last heard from this long ago counts as gone.
	// The kernel keeps such neighbor entries (STALE) as long as the table
	// is small, which is why the state alone is not enough.
	idleFor = 30 * time.Minute
)

var deviceStateRank = map[string]int{"": 0, DeviceOffline: 1, DeviceIdle: 2, DeviceActive: 3}

type neighbor struct {
	IP        netip.Addr
	Dev, MAC  string
	States    []string
	Confirmed time.Duration // since the device last proved it is there
}

// state classifies one neighbor entry: REACHABLE, DELAY and PROBE were
// confirmed (or are being checked) right now; STALE is a device that was
// there and has been quiet since; FAILED and INCOMPLETE did not answer.
func (n neighbor) state() string {
	for _, s := range n.States {
		switch s {
		case "REACHABLE", "DELAY", "PROBE", "PERMANENT", "NOARP":
			return DeviceActive
		case "STALE":
			if n.Confirmed < idleFor {
				return DeviceIdle
			}
		}
	}
	return DeviceOffline
}

// parseNeighbors reads `ip -j -s neigh show` (IPv4 and IPv6).
func parseNeighbors(js string) []neighbor {
	var raw []struct {
		Dst       string   `json:"dst"`
		Dev       string   `json:"dev"`
		LLAddr    string   `json:"lladdr"`
		Confirmed *int64   `json:"confirmed"`
		State     []string `json:"state"`
	}
	if json.Unmarshal([]byte(js), &raw) != nil {
		return nil
	}
	var out []neighbor
	for _, r := range raw {
		ip, err := netip.ParseAddr(r.Dst)
		if err != nil || r.LLAddr == "" {
			continue
		}
		n := neighbor{IP: ip, Dev: r.Dev, MAC: strings.ToLower(r.LLAddr), States: r.State, Confirmed: 24 * time.Hour}
		if r.Confirmed != nil {
			n.Confirmed = time.Duration(*r.Confirmed) * time.Second
		}
		out = append(out, n)
	}
	return out
}

func demoDevices(cfg *config.Config) []Device {
	lan := "lan"
	if len(cfg.LANs) > 0 {
		lan = cfg.LANs[0].ID
	}
	names := []string{"macbook-pro", "iphone", "ipad", "living-room-tv", "nas", "printer", "xbox", "pixel-8", "thermostat", "doorbell", "office-pc", "echo-dot"}
	out := []Device{}
	for i, n := range names {
		st := DeviceActive
		switch i {
		case 5:
			st = DeviceOffline
		case 3, 9:
			st = DeviceIdle
		}
		d := Device{
			MAC: "3c:22:fb:" + strconv.FormatInt(int64(16+i), 16) + ":4a:" + strconv.FormatInt(int64(32+i*7), 16),
			IP:  "192.168.1." + strconv.Itoa(100+i*3), Hostname: n, Vendor: "Apple", LAN: lan, IPv6: []string{},
			State: st, Online: st != DeviceOffline, Static: n == "nas" || n == "printer",
		}
		if i%3 == 0 {
			d.IPv6 = []string{"2001:db8:4a1:0:" + strconv.FormatInt(int64(0x3e00+i*17), 16) + "::" + strconv.Itoa(i+2)}
		}
		if meta := cfg.FindDeviceMeta(d.MAC); meta != nil {
			d.CustomName = meta.Name
			d.Category = meta.Category
			d.Notes = meta.Notes
		}
		out = append(out, d)
	}
	return out
}
