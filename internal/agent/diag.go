package agent

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gatenova/internal/config"
)

// Diagnostics run fixed programs with validated arguments only.

var reHost = regexp.MustCompile(`^[a-zA-Z0-9:]([a-zA-Z0-9.\-:]{0,252})$`)

func validHost(h string) bool {
	if strings.HasPrefix(h, "-") || !reHost.MatchString(h) {
		return false
	}
	if strings.Contains(h, ":") {
		return net.ParseIP(h) != nil
	}
	return true
}

func (a *Agent) Ping(host string, count int, wan string) (string, error) {
	if !validHost(host) {
		return "", fmt.Errorf("invalid host")
	}
	if count < 1 || count > 10 {
		count = 4
	}
	args := []string{"-n", "-c", strconv.Itoa(count), "-W", "2"}
	if wan != "" {
		a.mu.Lock()
		w := a.running.FindWAN(wan)
		idx := a.running.WANIndex(wan)
		a.mu.Unlock()
		if w == nil {
			return "", fmt.Errorf("unknown WAN")
		}
		args = append(args, "-m", strconv.Itoa(idx+1), "-I", w.IfName())
	}
	args = append(args, host)
	if a.sys.DryRun() {
		return demoPing(host, count), nil
	}
	out, err := a.sys.Run("ping", args...)
	if err != nil && out == "" {
		return err.Error(), nil
	}
	return out, nil
}

func (a *Agent) Traceroute(host string) (string, error) {
	if !validHost(host) {
		return "", fmt.Errorf("invalid host")
	}
	if a.sys.DryRun() {
		return " 1?: [LOCALHOST]                      pmtu 1500\n 1:  203.0.113.1                                           1.204ms\n 2:  198.51.100.17                                         6.512ms\n 3:  " + host + "                                       9.877ms reached\n     Resume: pmtu 1500 hops 3 back 3\n", nil
	}
	out, err := a.sys.Run("tracepath", "-n", "-m", "20", host)
	if err != nil && out == "" {
		return err.Error(), nil
	}
	return out, nil
}

type LookupResult struct {
	Server string   `json:"server"`
	Addrs  []string `json:"addrs"`
	TimeMs float64  `json:"time_ms"`
	Error  string   `json:"error,omitempty"`
}

// Lookup resolves a name through the router's own resolver.
func (a *Agent) Lookup(name string) LookupResult {
	if !validHost(name) {
		return LookupResult{Error: "invalid name"}
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, "127.0.0.1:53")
	}}
	if a.sys.DryRun() {
		r = net.DefaultResolver
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	addrs, err := r.LookupHost(ctx, name)
	res := LookupResult{Server: "127.0.0.1", Addrs: addrs, TimeMs: round1(float64(time.Since(start).Microseconds()) / 1000)}
	if err != nil {
		res.Error = err.Error()
	}
	if res.Addrs == nil {
		res.Addrs = []string{}
	}
	return res
}

// ConnState is one row of the connection tracking table.
type ConnState struct {
	Proto string `json:"proto"`
	State string `json:"state"`
	Src   string `json:"src"`
	Dst   string `json:"dst"`
	Sport string `json:"sport"`
	Dport string `json:"dport"`
	NAT   string `json:"nat,omitempty"`
	TTL   int    `json:"ttl"`
}

func (a *Agent) States(limit int) ([]ConnState, int, error) {
	if a.sys.DryRun() {
		return demoStates(), 3, nil
	}
	out, err := a.sys.Run("conntrack", "-L", "-o", "extended")
	if err != nil && out == "" {
		return nil, 0, err
	}
	var rows []ConnState
	total := 0
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		total++
		if len(rows) >= limit {
			continue
		}
		cs := ConnState{Proto: f[2]}
		cs.TTL, _ = strconv.Atoi(f[4])
		kv := map[string][]string{}
		for _, x := range f[5:] {
			if k, v, ok := strings.Cut(x, "="); ok {
				kv[k] = append(kv[k], v)
			} else if cs.State == "" && strings.ToUpper(x) == x && !strings.HasPrefix(x, "[") {
				cs.State = x
			}
		}
		pick := func(k string, i int) string {
			if len(kv[k]) > i {
				return kv[k][i]
			}
			return ""
		}
		cs.Src, cs.Dst, cs.Sport, cs.Dport = pick("src", 0), pick("dst", 0), pick("sport", 0), pick("dport", 0)
		// Reply direction: src of the reply is where the packet really went.
		if rs := pick("src", 1); rs != "" && rs != cs.Dst {
			cs.NAT = "→ " + rs
		} else if rd := pick("dst", 1); rd != "" && rd != cs.Src {
			cs.NAT = "via " + rd
		}
		rows = append(rows, cs)
	}
	if rows == nil {
		rows = []ConnState{}
	}
	return rows, total, nil
}

// KillStateRequest identifies either one connection (proto + endpoints/ports)
// or all connections involving one IP address (src only).
type KillStateRequest struct {
	Proto string `json:"proto,omitempty"`
	Src   string `json:"src"`
	Dst   string `json:"dst,omitempty"`
	Sport string `json:"sport,omitempty"`
	Dport string `json:"dport,omitempty"`
}

func validPortString(s string) bool {
	if s == "" {
		return true
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

// KillState terminates matching connection-tracking entries immediately.
func (a *Agent) KillState(req KillStateRequest) (int, error) {
	srcAddr, err := netip.ParseAddr(strings.TrimSpace(req.Src))
	if err != nil || srcAddr.Zone() != "" {
		return 0, fmt.Errorf("invalid source address")
	}
	proto := strings.ToLower(strings.TrimSpace(req.Proto))
	switch proto {
	case "", "tcp", "udp", "icmp", "icmpv6":
	default:
		return 0, fmt.Errorf("unsupported protocol")
	}
	var dstAddr netip.Addr
	if d := strings.TrimSpace(req.Dst); d != "" {
		dstAddr, err = netip.ParseAddr(d)
		if err != nil || dstAddr.Zone() != "" {
			return 0, fmt.Errorf("invalid destination address")
		}
	}
	sp, dp := strings.TrimSpace(req.Sport), strings.TrimSpace(req.Dport)
	if !validPortString(sp) || !validPortString(dp) {
		return 0, fmt.Errorf("invalid port")
	}
	if a.sys.DryRun() {
		return 1, nil
	}
	fam := "ipv4"
	if srcAddr.Is6() {
		fam = "ipv6"
	}
	// If only an IP is provided (e.g. dropping all active sessions for a
	// blocked host), clear every connection it takes part in: as source,
	// as destination, and as the inside end of a port forward (whose
	// original destination is the WAN address).
	if proto == "" && !dstAddr.IsValid() && sp == "" && dp == "" {
		killed := 0
		for _, flag := range []string{"-s", "-d", "--reply-src"} {
			out, runErr := a.sys.Run("conntrack", "-D", "-f", fam, flag, srcAddr.String())
			killed += parseConntrackDeleted(out)
			if runErr != nil && !strings.Contains(strings.ToLower(out), "0 flow entries") && !strings.Contains(strings.ToLower(runErr.Error()), "0 flow entries") {
				// conntrack returns non-zero when 0 entries match; ignore empty misses.
				if !strings.Contains(strings.ToLower(out), "no such") {
					continue
				}
			}
		}
		return killed, nil
	}
	args := []string{"-D", "-f", fam}
	if proto != "" {
		args = append(args, "-p", proto)
	}
	args = append(args, "-s", srcAddr.String())
	if dstAddr.IsValid() {
		args = append(args, "-d", dstAddr.String())
	}
	if (proto == "tcp" || proto == "udp") && sp != "" {
		args = append(args, "--sport", sp)
	}
	if (proto == "tcp" || proto == "udp") && dp != "" {
		args = append(args, "--dport", dp)
	}
	out, runErr := a.sys.Run("conntrack", args...)
	n := parseConntrackDeleted(out)
	if runErr != nil && n == 0 && !strings.Contains(strings.ToLower(out+runErr.Error()), "0 flow entries") {
		return 0, nil
	}
	return n, nil
}

var reConntrackDel = regexp.MustCompile(`(\d+)\s+flow\s+entr`)

func parseConntrackDeleted(out string) int {
	if m := reConntrackDel.FindStringSubmatch(out); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// Neighbor is an ARP/NDP entry.
type Neighbor struct {
	IP    string `json:"ip"`
	MAC   string `json:"mac"`
	Dev   string `json:"dev"`
	State string `json:"state"`
}

func (a *Agent) Neighbors() []Neighbor {
	out := []Neighbor{}
	if a.sys.DryRun() {
		for _, d := range demoDevices(a.running) {
			out = append(out, Neighbor{IP: d.IP, MAC: d.MAC, Dev: "br-lan", State: map[bool]string{true: "REACHABLE", false: "STALE"}[d.Online]})
		}
		return out
	}
	text, _ := a.sys.Run("ip", "neigh", "show")
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[1] != "dev" {
			continue
		}
		n := Neighbor{IP: f[0], Dev: f[2], State: f[len(f)-1]}
		for i := range f {
			if f[i] == "lladdr" && i+1 < len(f) {
				n.MAC = f[i+1]
			}
		}
		out = append(out, n)
	}
	return out
}

func (a *Agent) Routes() string {
	if a.sys.DryRun() {
		return "default dev ppp-wan1 table 101 scope link\ndefault via 100.64.0.1 dev eth1 table 102 proto dhcp\n192.168.1.0/24 dev br-lan proto kernel scope link src 192.168.1.1\n"
	}
	v4, _ := a.sys.Run("ip", "-4", "route", "show", "table", "all")
	v6, _ := a.sys.Run("ip", "-6", "route", "show")
	rules, _ := a.sys.Run("ip", "-4", "rule", "show")
	return "# IPv4 routes (all tables)\n" + v4 + "\n# IPv6 routes\n" + v6 + "\n# IPv4 policy rules\n" + rules
}

// LogEntry is one firewall log line (built-in drops or user rules with logging).
type LogEntry struct {
	Time   string `json:"time"`
	Rule   string `json:"rule"`
	Action string `json:"action,omitempty"`
	In     string `json:"in"`
	Out    string `json:"out"`
	Src    string `json:"src"`
	Dst    string `json:"dst"`
	Proto  string `json:"proto"`
	Sport  string `json:"sport"`
	Dport  string `json:"dport"`
	// SrcCC and DstCC: where a public address is registered, when the log
	// is asked for countries.
	SrcCC string `json:"src_cc,omitempty"`
	DstCC string `json:"dst_cc,omitempty"`
}

var reLog = regexp.MustCompile(`^(\S+) .*\bgn:(\S+) (.*)$`)

func logActionForRule(rule string, byID map[string]string) string {
	if act, ok := byID[rule]; ok {
		return act
	}
	switch rule {
	case "default-drop", "wan-spoofed", "wan-reserved", "wan-ip-options", "wan-private", "guest-isolated", "mgmt-blocked", "quarantined", "threat-feed", "country":
		return "block"
	}
	return ""
}

func (a *Agent) ClearFirewallLog() {
	a.fwLogMu.Lock()
	a.fwLogSince = time.Now().UTC()
	a.fwLogMu.Unlock()
}

func (a *Agent) FirewallLog(limit int) []LogEntry {
	a.fwLogMu.Lock()
	since := a.fwLogSince
	a.fwLogMu.Unlock()
	a.mu.Lock()
	ruleActions := make(map[string]string, len(a.running.Firewall.Rules))
	for _, r := range a.running.Firewall.Rules {
		ruleActions[r.ID] = string(r.Action)
	}
	a.mu.Unlock()
	out := []LogEntry{}
	if a.sys.DryRun() {
		now := time.Now()
		demoRules := []string{"default-drop", "wan-spoofed", "default-drop", "iot-no-lan", "wan-private", "default-drop", "guest-isolated", "default-drop"}
		demoPorts := []string{"22", "445", "3389", "445", "8080", "23", "80", "5900"}
		for i := 0; i < 8; i++ {
			ts := now.Add(-time.Duration((i+1)*97) * time.Second)
			if !since.IsZero() && !ts.After(since) {
				continue
			}
			rule := demoRules[i%len(demoRules)]
			inIf, outIf := "eth0", ""
			src, dst := demoLogSources[i%len(demoLogSources)].addr, "203.0.113.45"
			switch rule { // the guards drop what may not come from the internet
			case "wan-spoofed":
				src = "192.168.1.55"
			case "wan-private":
				src = "10.0.0.138"
			}
			if rule == "iot-no-lan" || rule == "guest-isolated" {
				inIf, outIf = "eth5", "br-lan"
				src, dst = "10.20.0."+strconv.Itoa(50+i), "192.168.1.10"
			}
			out = append(out, LogEntry{
				Time: ts.Format(time.RFC3339), Rule: rule, Action: logActionForRule(rule, ruleActions),
				In: inIf, Out: outIf, Src: src, Dst: dst, Proto: "TCP",
				Sport: strconv.Itoa(40000 + i*13), Dport: demoPorts[i%len(demoPorts)],
			})
		}
		return out
	}
	args := []string{"-k", "--no-pager", "-o", "short-iso", "-n", strconv.Itoa(limit * 4), "-g", "gn:"}
	if !since.IsZero() {
		args = append(args, "--since", since.UTC().Format("2006-01-02 15:04:05 UTC"))
	}
	text, _ := a.sys.Run("journalctl", args...)
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		m := reLog.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		if !since.IsZero() {
			if ts, err := time.Parse(time.RFC3339, m[1]); err == nil && ts.Before(since) {
				continue
			}
		}
		e := LogEntry{Time: m[1], Rule: m[2], Action: logActionForRule(m[2], ruleActions)}
		for _, kv := range strings.Fields(m[3]) {
			k, v, _ := strings.Cut(kv, "=")
			switch k {
			case "IN":
				e.In = v
			case "OUT":
				e.Out = v
			case "SRC":
				e.Src = v
			case "DST":
				e.Dst = v
			case "PROTO":
				e.Proto = v
			case "SPT":
				e.Sport = v
			case "DPT":
				e.Dport = v
			}
		}
		out = append(out, e)
	}
	return out
}

// Exposure explains, in one list, everything reachable from the internet.
type Exposure struct {
	Forwards  []ExposedForward `json:"forwards"`
	WANRules  []ExposedRule    `json:"wan_rules"`
	Listening []Listener       `json:"listening"`
	Summary   string           `json:"summary"`
}

type ExposedForward struct {
	Name     string `json:"name"`
	WAN      string `json:"wan"`
	Protocol string `json:"protocol"`
	Port     string `json:"port"`
	Target   string `json:"target"`
	Source   string `json:"source"`
}

type ExposedRule struct {
	ID          string `json:"id"`
	WAN         string `json:"wan"`
	Description string `json:"description"`
	Protocol    string `json:"protocol"`
	Destination string `json:"destination"`
	Port        string `json:"port"`
}

type Listener struct {
	Proto   string `json:"proto"`
	Port    int    `json:"port"`
	Addr    string `json:"addr"`
	Service string `json:"service"`
	FromWAN bool   `json:"from_wan"`
}

func (a *Agent) Exposure() Exposure {
	a.mu.Lock()
	cfg := a.running
	a.mu.Unlock()
	ex := Exposure{Forwards: []ExposedForward{}, WANRules: []ExposedRule{}, Listening: []Listener{}}
	wanName := func(id string) string {
		if id == "any" {
			return "All WANs"
		}
		if w := cfg.FindWAN(id); w != nil {
			return w.Name
		}
		return id
	}
	for _, pf := range cfg.PortForwards {
		if !pf.Enabled {
			continue
		}
		target := pf.InternalIP
		if pf.InternalPort != "" {
			target += ":" + pf.InternalPort
		}
		ex.Forwards = append(ex.Forwards, ExposedForward{Name: pf.Name, WAN: wanName(pf.WAN), Protocol: strings.ToUpper(pf.Protocol), Port: pf.ExternalPort, Target: target, Source: pf.Source})
	}
	for _, r := range cfg.Firewall.Rules {
		if !r.Enabled || r.Action != config.ActPass || cfg.FindWAN(r.Interface) == nil {
			continue
		}
		ex.WANRules = append(ex.WANRules, ExposedRule{ID: r.ID, WAN: wanName(r.Interface), Description: r.Description, Protocol: r.Protocol, Destination: r.Destination, Port: r.DestPort})
	}
	for _, m := range a.UPnPMappings() {
		ex.Forwards = append(ex.Forwards, ExposedForward{Name: "UPnP: " + strings.TrimSpace(m.Description), WAN: wanName(cfg.UPnP.WAN),
			Protocol: m.Protocol, Port: strconv.Itoa(m.ExternalPort), Target: m.Target, Source: "any"})
	}
	if cfg.WireGuard.Enabled {
		// Answers only peers that know its key, but the port is open.
		ex.WANRules = append(ex.WANRules, ExposedRule{ID: "wireguard", WAN: "All WANs", Description: "WireGuard VPN",
			Protocol: "udp", Destination: "self", Port: strconv.Itoa(cfg.WireGuard.ListenPort)})
	}
	exposedListeners := 0
	for _, l := range listeners(a.sys.DryRun()) {
		l.Service = serviceNameFor(cfg, l)
		l.FromWAN = listenerOpenFromWAN(cfg, l)
		if l.FromWAN {
			exposedListeners++
		}
		ex.Listening = append(ex.Listening, l)
	}
	ex.Summary = exposureSummary(len(ex.Forwards) + len(ex.WANRules) + exposedListeners)
	return ex
}

func exposureSummary(n int) string {
	switch n {
	case 0:
		return "Nothing behind GateNova is reachable from the internet."
	case 1:
		return "1 service or port is reachable from the internet."
	}
	return fmt.Sprintf("%d services or ports are reachable from the internet.", n)
}

func serviceNameFor(cfg *config.Config, l Listener) string {
	proto := strings.ToLower(strings.TrimSuffix(l.Proto, "6"))
	if proto == "tcp" {
		if l.Port == cfg.Management.HTTPSPort {
			return "Web interface"
		}
		if cfg.Management.SSH.Enabled && l.Port == cfg.Management.SSH.Port {
			return "SSH"
		}
		if cfg.UPnP.Enabled && l.Port == config.UPnPHTTPPort {
			return "UPnP"
		}
	}
	if proto == "udp" {
		if cfg.WireGuard.Enabled && l.Port == cfg.WireGuard.ListenPort {
			return "WireGuard VPN"
		}
		if cfg.UPnP.Enabled && (l.Port == 1900 || l.Port == 5351) {
			return "UPnP / NAT-PMP"
		}
	}
	if l.Service != "" {
		return l.Service
	}
	return wellKnown[l.Port]
}

func portMatchesSpec(cfg *config.Config, spec string, port int) bool {
	if strings.HasPrefix(spec, "alias:") {
		a := cfg.FindAlias(strings.TrimPrefix(spec, "alias:"))
		if a == nil || a.Type != config.AliasPorts {
			return false
		}
		for _, v := range a.Values {
			if lo, hi, ok := config.ParsePortRange(v); ok && port >= lo && port <= hi {
				return true
			}
		}
		return false
	}
	lo, hi, ok := config.ParsePortRange(spec)
	return ok && port >= lo && port <= hi
}

func listenerOpenFromWAN(cfg *config.Config, l Listener) bool {
	if l.Addr == "127.0.0.1" || l.Addr == "::1" || strings.HasPrefix(l.Addr, "127.") {
		return false
	}
	proto := strings.ToLower(strings.TrimSuffix(l.Proto, "6"))
	// Management ports are unconditionally dropped from WAN before user rules.
	if proto == "tcp" && (l.Port == 80 || l.Port == cfg.Management.HTTPSPort || (cfg.Management.SSH.Enabled && l.Port == cfg.Management.SSH.Port)) {
		return false
	}
	// WireGuard listens on WAN when enabled.
	if proto == "udp" && cfg.WireGuard.Enabled && l.Port == cfg.WireGuard.ListenPort {
		return true
	}
	for _, r := range cfg.Firewall.Rules {
		if !r.Enabled || r.Action != config.ActPass || cfg.FindWAN(r.Interface) == nil {
			continue
		}
		if r.Destination != "self" && r.Destination != "any" {
			continue
		}
		if r.Protocol != "any" && !strings.Contains(r.Protocol, proto) {
			continue
		}
		if r.DestPort == "" {
			return true
		}
		if portMatchesSpec(cfg, r.DestPort, l.Port) {
			return true
		}
	}
	return false
}

var wellKnown = map[int]string{53: "DNS", 67: "DHCP server", 68: "DHCP client", 80: "Web interface (redirect)", 443: "Web interface", 546: "DHCPv6 client", 123: "NTP"}

// listeners parses /proc/net/{tcp,udp}{,6} for sockets bound on the router.
func listeners(dry bool) []Listener {
	if dry {
		return []Listener{{"TCP", 53, "0.0.0.0", "DNS", false}, {"UDP", 53, "0.0.0.0", "DNS", false}, {"UDP", 67, "0.0.0.0", "DHCP server", false}, {"TCP", 443, "::", "Web UI", false}, {"TCP", 80, "::", "Web UI (redirect)", false}}
	}
	seen := map[string]bool{}
	var out []Listener
	for _, src := range []struct{ file, proto string }{{"tcp", "TCP"}, {"tcp6", "TCP"}, {"udp", "UDP"}, {"udp6", "UDP"}} {
		f, err := os.Open("/proc/net/" + src.file)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan()
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) < 4 {
				continue
			}
			if src.proto == "TCP" && fs[3] != "0A" { // LISTEN
				continue
			}
			if src.proto == "UDP" && fs[3] != "07" { // unconnected
				continue
			}
			addrHex, portHex, _ := strings.Cut(fs[1], ":")
			port, _ := strconv.ParseInt(portHex, 16, 32)
			addr := decodeProcAddr(addrHex)
			if strings.HasPrefix(addr, "127.") || addr == "::1" {
				continue
			}
			key := fmt.Sprintf("%s/%d/%s", src.proto, port, addr)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, Listener{Proto: src.proto, Port: int(port), Addr: addr, Service: wellKnown[int(port)]})
		}
		f.Close()
	}
	return out
}

func decodeProcAddr(h string) string {
	b, err := hex.DecodeString(h)
	if err != nil {
		return h
	}
	// /proc stores addresses as host-endian 32-bit words.
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return net.IP(b).String()
}

func demoPing(host string, count int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "PING %s 56(84) bytes of data.\n", host)
	for i := 1; i <= count; i++ {
		fmt.Fprintf(&b, "64 bytes from %s: icmp_seq=%d ttl=57 time=%.1f ms\n", host, i, 8.2+float64(i%3)*0.7)
	}
	fmt.Fprintf(&b, "\n--- %s ping statistics ---\n%d packets transmitted, %d received, 0%% packet loss\nrtt min/avg/max/mdev = 8.2/8.9/9.6/0.5 ms\n", host, count, count)
	return b.String()
}

func demoStates() []ConnState {
	return []ConnState{
		{Proto: "tcp", State: "ESTABLISHED", Src: "192.168.1.103", Dst: "142.250.72.14", Sport: "52144", Dport: "443", NAT: "via 203.0.113.45", TTL: 431980},
		{Proto: "udp", Src: "192.168.1.106", Dst: "1.1.1.1", Sport: "40122", Dport: "53", TTL: 28},
		{Proto: "tcp", State: "TIME_WAIT", Src: "192.168.1.115", Dst: "17.253.144.10", Sport: "61002", Dport: "443", NAT: "via 203.0.113.45", TTL: 95},
	}
}
