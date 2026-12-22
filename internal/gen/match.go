package gen

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"gatenova/internal/config"
)

// MatchRequest describes a simulated packet for firewall policy lookup.
type MatchRequest struct {
	Interface   string `json:"interface"` // LAN id, WAN id, or "wg"
	Protocol    string `json:"protocol"`  // tcp | udp | icmp
	Source      string `json:"source"`
	Destination string `json:"destination"`
	DestPort    int    `json:"dest_port,omitempty"`
}

// MatchResult reports which built-in policy, port forward, or user rule would
// handle a packet matching MatchRequest.
type MatchResult struct {
	Verdict   string `json:"verdict"` // pass | block | reject
	MatchedBy string `json:"matched_by"`
	RuleID    string `json:"rule_id,omitempty"`
	Detail    string `json:"detail"`
	Evaluated int    `json:"evaluated"`
}

var reservedV4 = mustPrefixes([]string{"0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4"})
var reservedV6 = mustPrefixes([]string{"::1/128", "::ffff:0.0.0.0/96", "ff00::/8"})
var privateV4 = mustPrefixes(PrivateSources)
var privateV6 = mustPrefixes([]string{"fc00::/7"})

func mustPrefixes(xs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(xs))
	for _, s := range xs {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func inAnyPrefix(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// MatchLive is runtime state the configuration alone cannot tell: the
// addresses the router has right now (dynamic WAN and IPv6 ones), the
// networks its WANs sit in, the IPv6 prefixes in use on each LAN, and the
// threat feed lists. Any of it may be missing; the lookup then falls back
// to what the configuration says.
type MatchLive struct {
	SelfAddrs []netip.Addr
	WANNets   []netip.Prefix
	LANNets6  map[string][]netip.Prefix
	Threat    func(netip.Addr) bool
	// CountryIn and CountryOut say why country blocking stops a new
	// connection from the internet, or a LAN device's connection out
	// ("" when it does not).
	CountryIn  func(src netip.Addr) string
	CountryOut func(dst netip.Addr) string
	// Scheduled rules are on or off as at Now (GateNova's local time),
	// unless Scheduled says otherwise for a rule: what the firewall holds.
	Now       time.Time
	Scheduled map[string]bool
}

// ruleOn says whether a rule takes part: a scheduled one only while its
// schedule is on. Without a time, schedules are not looked at.
func (m *matchCtx) ruleOn(r *config.Rule) bool {
	if r.Schedule == nil || m.live == nil {
		return true
	}
	if on, ok := m.live.Scheduled[r.ID]; ok {
		return on
	}
	return m.live.Now.IsZero() || r.Schedule.ActiveAt(m.live.Now)
}

// TestRuleMatch evaluates a simulated packet against c using the same
// precedence as the compiled firewall ruleset.
func TestRuleMatch(c *config.Config, req MatchRequest) (MatchResult, error) {
	return TestRuleMatchLive(c, nil, req)
}

type matchCtx struct {
	c        *config.Config
	live     *MatchLive
	ingress  string // interface ID the packet arrives on
	egress   string // LAN ID, "wg", "wan", or "" for the router itself
	src, dst netip.Addr
	isSelf   bool
}

// TestRuleMatchLive is TestRuleMatch with runtime state; live may be nil.
func TestRuleMatchLive(c *config.Config, live *MatchLive, req MatchRequest) (MatchResult, error) {
	src, err := netip.ParseAddr(strings.TrimSpace(req.Source))
	if err != nil || src.Zone() != "" {
		return MatchResult{}, fmt.Errorf("enter a valid source IP address")
	}
	dst, err := netip.ParseAddr(strings.TrimSpace(req.Destination))
	if err != nil || dst.Zone() != "" {
		return MatchResult{}, fmt.Errorf("enter a valid destination IP address")
	}
	src, dst = src.Unmap(), dst.Unmap()
	if src.Is4() != dst.Is4() {
		return MatchResult{}, fmt.Errorf("source and destination must use the same IP version")
	}
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	switch proto {
	case "tcp", "udp", "icmp":
	default:
		return MatchResult{}, fmt.Errorf("protocol must be tcp, udp, or icmp")
	}
	if req.DestPort < 0 || req.DestPort > 65535 {
		return MatchResult{}, fmt.Errorf("destination port must be between 1 and 65535")
	}
	if (proto == "tcp" || proto == "udp") && req.DestPort == 0 {
		return MatchResult{}, fmt.Errorf("enter a destination port for TCP or UDP")
	}

	lan := c.FindLAN(req.Interface)
	wan := c.FindWAN(req.Interface)
	isWG := req.Interface == config.WGID && c.WireGuard.Enabled
	if lan == nil && (wan == nil || !wan.Enabled) && !isWG {
		return MatchResult{}, fmt.Errorf("unknown or disabled interface")
	}
	isWAN := wan != nil

	m := &matchCtx{c: c, live: live, ingress: req.Interface, src: src, dst: dst}
	m.isSelf = m.routerAddr(dst)
	m.egress = m.egressOf(dst)
	isSelf := m.isSelf
	mgmtPort := proto == "tcp" && (req.DestPort == 80 || req.DestPort == c.Management.HTTPSPort || (c.Management.SSH.Enabled && req.DestPort == c.Management.SSH.Port))
	webPort := proto == "tcp" && (req.DestPort == 80 || req.DestPort == c.Management.HTTPSPort)
	mgmtAllowed := !isWAN && isMgmtInterface(c, req.Interface)

	// 1. WAN guard (inbound from internet)
	if isWAN {
		if src.Is4() && m.localNet4(src) {
			return MatchResult{
				Verdict:   "block",
				MatchedBy: "WAN guard: spoofed source",
				Detail:    "The source address belongs to a LAN or VPN network but arrived on a WAN.",
			}, nil
		}
		if (src.Is4() && inAnyPrefix(src, reservedV4)) || (src.Is6() && inAnyPrefix(src, reservedV6)) {
			return MatchResult{
				Verdict:   "block",
				MatchedBy: "WAN guard: reserved range",
				Detail:    "The source address is in a reserved range that never comes from the internet.",
			}, nil
		}
		if !wan.AllowPrivate && ((src.Is4() && inAnyPrefix(src, privateV4)) || (src.Is6() && inAnyPrefix(src, privateV6))) && !m.inWANNet(src) {
			return MatchResult{
				Verdict:   "block",
				MatchedBy: "WAN guard: private network",
				Detail:    "Private and CGNAT source addresses are blocked on this WAN unless allowed in its settings.",
			}, nil
		}
		if live != nil && live.Threat != nil && live.Threat(src) {
			return MatchResult{
				Verdict:   "block",
				MatchedBy: "Threat feed",
				Detail:    "The source address is on an enabled threat feed list.",
			}, nil
		}
		if live != nil && live.CountryIn != nil {
			if why := live.CountryIn(src); why != "" {
				return MatchResult{Verdict: "block", MatchedBy: "Country blocking", Detail: why}, nil
			}
		}
		if c.WireGuard.Enabled && isSelf && proto == "udp" && req.DestPort == c.WireGuard.ListenPort {
			return MatchResult{
				Verdict:   "pass",
				MatchedBy: "WireGuard",
				Detail:    fmt.Sprintf("UDP port %d is open for WireGuard peers.", c.WireGuard.ListenPort),
			}, nil
		}
		if isSelf && mgmtPort {
			return MatchResult{
				Verdict:   "block",
				MatchedBy: "Management port protected",
				Detail:    "Web and SSH administration ports are never reachable from a WAN.",
			}, nil
		}
		// Port forwards (IPv4 inbound)
		if src.Is4() {
			for _, pf := range c.PortForwards {
				if !pf.Enabled || (pf.WAN != "any" && pf.WAN != wan.ID) {
					continue
				}
				if !protoMatches(pf.Protocol, proto) {
					continue
				}
				if !matchPortSpec(c, pf.ExternalPort, req.DestPort) {
					continue
				}
				if !m.endpoint(pf.Source, src, true) {
					continue
				}
				target := pf.InternalIP
				if pf.InternalPort != "" {
					target += ":" + pf.InternalPort
				}
				return MatchResult{
					Verdict:   "pass",
					MatchedBy: "Port forward: " + pf.Name,
					RuleID:    pf.ID,
					Detail:    fmt.Sprintf("Matched port forward \"%s\" to %s.", pf.Name, target),
				}, nil
			}
		}
	} else {
		// 2. Threat feeds (outbound), then router services and anti-lockout.
		if live != nil && live.Threat != nil && live.Threat(dst) {
			return MatchResult{
				Verdict:   "block",
				MatchedBy: "Threat feed",
				Detail:    "The destination address is on an enabled threat feed list.",
			}, nil
		}
		if live != nil && live.CountryOut != nil && !isSelf {
			if why := live.CountryOut(dst); why != "" {
				return MatchResult{Verdict: "block", MatchedBy: "Country blocking", Detail: why}, nil
			}
		}
		if isSelf && mgmtAllowed && webPort {
			return MatchResult{
				Verdict:   "pass",
				MatchedBy: "Anti-lockout",
				Detail:    "The web interface is always reachable from management networks.",
			}, nil
		}
		if isSelf && mgmtAllowed && c.Management.SSH.Enabled && proto == "tcp" && req.DestPort == c.Management.SSH.Port {
			return MatchResult{
				Verdict:   "pass",
				MatchedBy: "SSH",
				Detail:    fmt.Sprintf("SSH port %d is allowed from management networks.", c.Management.SSH.Port),
			}, nil
		}
		if isSelf && ((proto == "udp" && (req.DestPort == 53 || req.DestPort == 67)) || (proto == "tcp" && req.DestPort == 53) || proto == "icmp") {
			return MatchResult{
				Verdict:   "pass",
				MatchedBy: "Essential services",
				Detail:    "DNS, DHCP and ping to GateNova are allowed from local networks.",
			}, nil
		}
		if isSelf && webPort && !mgmtAllowed {
			return MatchResult{
				Verdict:   "block",
				MatchedBy: "Management port protected",
				Detail:    "The web interface is only reachable from management networks.",
			}, nil
		}
	}

	// 3. Ordered user rules for this interface
	evaluated := 0
	for _, r := range c.Firewall.Rules {
		if !r.Enabled || r.Interface != req.Interface || !m.ruleOn(&r) {
			continue
		}
		evaluated++
		if (r.Family == "ipv4" && !src.Is4()) || (r.Family == "ipv6" && !src.Is6()) {
			continue
		}
		if !protoMatches(r.Protocol, proto) {
			continue
		}
		if !m.endpoint(r.Source, src, true) {
			continue
		}
		if !m.endpoint(r.Destination, dst, false) {
			continue
		}
		if r.DestPort != "" && !matchPortSpec(c, r.DestPort, req.DestPort) {
			continue
		}
		name := r.Description
		if name == "" {
			name = "Rule " + r.ID
		}
		return MatchResult{
			Verdict:   string(r.Action),
			MatchedBy: name,
			RuleID:    r.ID,
			Detail:    fmt.Sprintf("Matched rule %d on %s.", evaluated, req.Interface),
			Evaluated: evaluated,
		}, nil
	}

	// 4. Zone policy (LAN / WireGuard), by where the packet leaves.
	role := ""
	if lan != nil {
		role = lan.Role
	} else if isWG {
		role = c.WireGuard.Role
	}
	switch role {
	case config.RoleTrusted:
		if out := c.FindLAN(m.egress); out != nil && out.Role == config.RoleGuest {
			return MatchResult{
				Verdict:   "block",
				MatchedBy: "Guest network isolation",
				Detail:    fmt.Sprintf("The guest network \"%s\" is isolated from trusted networks.", out.Name),
				Evaluated: evaluated,
			}, nil
		}
		return MatchResult{
			Verdict:   "pass",
			MatchedBy: "Trusted network policy",
			Detail:    "Trusted networks allow all traffic no rule matched.",
			Evaluated: evaluated,
		}, nil
	case config.RoleGuest, config.RoleIoT:
		if m.egress == "wan" {
			return MatchResult{
				Verdict:   "pass",
				MatchedBy: "Internet-only network policy",
				Detail:    "Guest and IoT networks reach the internet but not local networks.",
				Evaluated: evaluated,
			}, nil
		}
	}

	// 5. Default deny
	return MatchResult{
		Verdict:   "block",
		MatchedBy: "Default deny",
		Detail:    "No rule matched, so the traffic is blocked.",
		Evaluated: evaluated,
	}, nil
}

func isMgmtInterface(c *config.Config, id string) bool {
	if len(c.LANs) > 0 && c.LANs[0].ID == id {
		return true
	}
	return contains(c.Management.AllowLANs, id)
}

// routerAddr reports whether a is one of the router's own addresses.
func (m *matchCtx) routerAddr(a netip.Addr) bool {
	if m.live != nil {
		for _, s := range m.live.SelfAddrs {
			if s.Unmap() == a {
				return true
			}
		}
	}
	c := m.c
	for i := range c.LANs {
		if p, err := netip.ParsePrefix(c.LANs[i].Address); err == nil && p.Addr() == a {
			return true
		}
	}
	if c.WireGuard.Enabled && c.WireGuard.Prefix().Addr() == a {
		return true
	}
	for _, w := range c.EnabledWANs() {
		if w.Static != nil {
			if p, err := netip.ParsePrefix(w.Static.Address); err == nil && p.Addr() == a {
				return true
			}
		}
	}
	return false
}

// localNet4 reports whether a is in a LAN, the WireGuard network, or a
// network behind a WireGuard site (the lan_nets4 set).
func (m *matchCtx) localNet4(a netip.Addr) bool {
	if !a.Is4() {
		return false
	}
	c := m.c
	for i := range c.LANs {
		if lanPrefix(&c.LANs[i]).Contains(a) {
			return true
		}
	}
	return m.wgNet(a)
}

func (m *matchCtx) wgNet(a netip.Addr) bool {
	c := m.c
	if !c.WireGuard.Enabled || !a.Is4() {
		return false
	}
	if c.WireGuard.Prefix().Contains(a) {
		return true
	}
	for _, peer := range c.WireGuard.Peers {
		if !peer.Enabled {
			continue
		}
		for _, n := range peer.Networks {
			if p, err := netip.ParsePrefix(n); err == nil && p.Contains(a) {
				return true
			}
		}
	}
	return false
}

func (m *matchCtx) inWANNet(a netip.Addr) bool {
	return m.live != nil && inAnyPrefix(a, m.live.WANNets)
}

// egressOf is the interface a packet to a leaves by: a LAN ID, "wg",
// "wan", or "" when a is the router itself.
func (m *matchCtx) egressOf(a netip.Addr) string {
	if m.isSelf {
		return ""
	}
	c := m.c
	for i := range c.LANs {
		l := &c.LANs[i]
		if a.Is4() && lanPrefix(l).Contains(a) {
			return l.ID
		}
		if a.Is6() && m.live != nil && inAnyPrefix(a, m.live.LANNets6[l.ID]) {
			return l.ID
		}
	}
	if m.wgNet(a) {
		return config.WGID
	}
	return "wan"
}

// endpoint matches a rule's source (isSrc) or destination like the
// compiled ruleset does: IPv6 "<lan>-net" is the LAN interface there,
// because IPv6 LAN prefixes are delegated at run time.
func (m *matchCtx) endpoint(spec string, addr netip.Addr, isSrc bool) bool {
	c := m.c
	switch {
	case spec == "" || spec == "any":
		return true
	case spec == "self":
		return !isSrc && m.isSelf
	case spec == config.WGID+"-net":
		return c.WireGuard.Enabled && addr.Is4() && c.WireGuard.Prefix().Contains(addr)
	case strings.HasSuffix(spec, "-net"):
		id := strings.TrimSuffix(spec, "-net")
		l := c.FindLAN(id)
		if l == nil {
			return false
		}
		if addr.Is4() {
			return lanPrefix(l).Contains(addr)
		}
		if isSrc {
			return m.ingress == id
		}
		return m.egress == id
	case strings.HasPrefix(spec, "alias:"):
		a := c.FindAlias(strings.TrimPrefix(spec, "alias:"))
		if a == nil || a.Type != config.AliasHosts {
			return false
		}
		for _, v := range a.Values {
			if addrMatchesSpec(v, addr) {
				return true
			}
		}
		return false
	default:
		return addrMatchesSpec(spec, addr)
	}
}

func protoMatches(ruleProto, pktProto string) bool {
	switch ruleProto {
	case "", "any":
		return true
	case "tcp/udp":
		return pktProto == "tcp" || pktProto == "udp"
	default:
		return ruleProto == pktProto
	}
}

func addrMatchesSpec(spec string, a netip.Addr) bool {
	if p, err := netip.ParsePrefix(spec); err == nil {
		return p.Contains(a)
	}
	if x, err := netip.ParseAddr(spec); err == nil {
		return x == a
	}
	return false
}

func matchPortSpec(c *config.Config, spec string, port int) bool {
	if spec == "" {
		return true
	}
	if strings.HasPrefix(spec, "alias:") {
		a := c.FindAlias(strings.TrimPrefix(spec, "alias:"))
		if a == nil || a.Type != config.AliasPorts {
			return false
		}
		for _, v := range a.Values {
			if portInToken(v, port) {
				return true
			}
		}
		return false
	}
	return portInToken(spec, port)
}

func portInToken(tok string, port int) bool {
	if lo, hi, ok := strings.Cut(tok, "-"); ok {
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		return err1 == nil && err2 == nil && port >= a && port <= b
	}
	n, err := strconv.Atoi(tok)
	return err == nil && port == n
}
