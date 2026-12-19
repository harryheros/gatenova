package gen

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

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

// TestRuleMatch evaluates a simulated packet against c using the same
// precedence as the compiled firewall ruleset.
func TestRuleMatch(c *config.Config, req MatchRequest) (MatchResult, error) {
	src, err := netip.ParseAddr(strings.TrimSpace(req.Source))
	if err != nil || src.Zone() != "" {
		return MatchResult{}, fmt.Errorf("enter a valid source IP address")
	}
	dst, err := netip.ParseAddr(strings.TrimSpace(req.Destination))
	if err != nil || dst.Zone() != "" {
		return MatchResult{}, fmt.Errorf("enter a valid destination IP address")
	}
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

	isSelf := isRouterSelfAddr(c, dst)
	mgmtPort := proto == "tcp" && (req.DestPort == 80 || req.DestPort == c.Management.HTTPSPort || (c.Management.SSH.Enabled && req.DestPort == c.Management.SSH.Port))
	webPort := proto == "tcp" && (req.DestPort == 80 || req.DestPort == c.Management.HTTPSPort)
	mgmtAllowed := !isWAN && isMgmtInterface(c, req.Interface)

	// 1. WAN guard (inbound from internet)
	if isWAN {
		if src.Is4() && isLocalSubnet4(c, src) {
			return MatchResult{
				Verdict:   "block",
				MatchedBy: "WAN guard: spoofed source",
				Detail:    "Source address belongs to a local LAN or VPN subnet arriving on a WAN interface.",
			}, nil
		}
		if (src.Is4() && inAnyPrefix(src, reservedV4)) || (src.Is6() && inAnyPrefix(src, reservedV6)) {
			return MatchResult{
				Verdict:   "block",
				MatchedBy: "WAN guard: reserved range",
				Detail:    "Source address falls in a reserved or non-routable range dropped on WAN.",
			}, nil
		}
		if !wan.AllowPrivate && ((src.Is4() && inAnyPrefix(src, privateV4)) || (src.Is6() && inAnyPrefix(src, privateV6))) {
			return MatchResult{
				Verdict:   "block",
				MatchedBy: "WAN guard: private network",
				Detail:    "Private or CGNAT source addresses are blocked on this WAN unless explicitly allowed.",
			}, nil
		}
		if c.WireGuard.Enabled && isSelf && proto == "udp" && req.DestPort == c.WireGuard.ListenPort {
			return MatchResult{
				Verdict:   "pass",
				MatchedBy: "WireGuard VPN service",
				Detail:    fmt.Sprintf("Inbound UDP port %d is open for WireGuard peers.", c.WireGuard.ListenPort),
			}, nil
		}
		if isSelf && mgmtPort {
			return MatchResult{
				Verdict:   "block",
				MatchedBy: "Management port protected",
				Detail:    "Web and SSH administration ports are never reachable from WAN.",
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
				if !matchEndpoint(c, pf.Source, src, false) {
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
					Detail:    fmt.Sprintf("Matched port forward \"%s\" redirecting to %s.", pf.Name, target),
				}, nil
			}
		}
	} else {
		// 2. Built-in LAN / WireGuard router services & anti-lockout
		if isSelf && mgmtAllowed && webPort {
			return MatchResult{
				Verdict:   "pass",
				MatchedBy: "Anti-lockout",
				Detail:    "Web administration interface is always reachable from allowed management networks.",
			}, nil
		}
		if isSelf && mgmtAllowed && c.Management.SSH.Enabled && proto == "tcp" && req.DestPort == c.Management.SSH.Port {
			return MatchResult{
				Verdict:   "pass",
				MatchedBy: "SSH console access",
				Detail:    fmt.Sprintf("SSH port %d is allowed from this management network.", c.Management.SSH.Port),
			}, nil
		}
		if isSelf && ((proto == "udp" && (req.DestPort == 53 || req.DestPort == 67)) || (proto == "tcp" && req.DestPort == 53) || proto == "icmp") {
			return MatchResult{
				Verdict:   "pass",
				MatchedBy: "Essential router services",
				Detail:    "DNS, DHCP, and ICMP ping to this router are permitted on local networks.",
			}, nil
		}
		if isSelf && mgmtPort && !mgmtAllowed {
			return MatchResult{
				Verdict:   "block",
				MatchedBy: "Management port protected",
				Detail:    "Administration ports are restricted to allowed management LANs.",
			}, nil
		}
	}

	// 3. Ordered user rules for this interface
	evaluated := 0
	for _, r := range c.Firewall.Rules {
		if !r.Enabled || r.Interface != req.Interface {
			continue
		}
		evaluated++
		if (r.Family == "ipv4" && !src.Is4()) || (r.Family == "ipv6" && !src.Is6()) {
			continue
		}
		if !protoMatches(r.Protocol, proto) {
			continue
		}
		if !matchEndpoint(c, r.Source, src, false) {
			continue
		}
		if !matchEndpoint(c, r.Destination, dst, isSelf) {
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
			Detail:    fmt.Sprintf("Matched user rule #%d on %s.", evaluated, req.Interface),
			Evaluated: evaluated,
		}, nil
	}

	// 4. Zone role policy (LAN / WireGuard)
	role := ""
	if lan != nil {
		role = lan.Role
	} else if isWG {
		role = c.WireGuard.Role
	}
	dstLAN := findLANForAddr(c, dst)
	switch role {
	case config.RoleTrusted:
		if dstLAN != nil && dstLAN.Role == config.RoleGuest {
			return MatchResult{
				Verdict:   "block",
				MatchedBy: "Guest network isolation",
				Detail:    fmt.Sprintf("Guest network \"%s\" is isolated from trusted zones.", dstLAN.Name),
				Evaluated: evaluated,
			}, nil
		}
		return MatchResult{
			Verdict:   "pass",
			MatchedBy: "Trusted zone policy",
			Detail:    "Trusted networks permit all remaining unmatched traffic.",
			Evaluated: evaluated,
		}, nil
	case config.RoleGuest, config.RoleIoT:
		if !isSelf && dstLAN == nil && !isLocalSubnet4(c, dst) {
			return MatchResult{
				Verdict:   "pass",
				MatchedBy: "Internet-only zone policy",
				Detail:    "Guest and IoT networks allow outbound internet traffic while blocking local subnets.",
				Evaluated: evaluated,
			}, nil
		}
	}

	// 5. Default deny
	return MatchResult{
		Verdict:   "block",
		MatchedBy: "Default deny",
		Detail:    "No rule matched; unmatched traffic is blocked by default.",
		Evaluated: evaluated,
	}, nil
}

func isMgmtInterface(c *config.Config, id string) bool {
	if len(c.LANs) > 0 && c.LANs[0].ID == id {
		return true
	}
	return contains(c.Management.AllowLANs, id)
}

func isRouterSelfAddr(c *config.Config, a netip.Addr) bool {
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

func isLocalSubnet4(c *config.Config, a netip.Addr) bool {
	if !a.Is4() {
		return false
	}
	for i := range c.LANs {
		if lanPrefix(&c.LANs[i]).Contains(a) {
			return true
		}
	}
	if c.WireGuard.Enabled {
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
	}
	return false
}

func findLANForAddr(c *config.Config, a netip.Addr) *config.LAN {
	if !a.Is4() {
		return nil
	}
	for i := range c.LANs {
		if lanPrefix(&c.LANs[i]).Contains(a) {
			return &c.LANs[i]
		}
	}
	return nil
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

func matchEndpoint(c *config.Config, spec string, addr netip.Addr, isSelf bool) bool {
	switch {
	case spec == "" || spec == "any":
		return true
	case spec == "self":
		return isSelf
	case spec == config.WGID+"-net":
		return c.WireGuard.Enabled && addr.Is4() && c.WireGuard.Prefix().Contains(addr)
	case strings.HasSuffix(spec, "-net"):
		l := c.FindLAN(strings.TrimSuffix(spec, "-net"))
		if l == nil {
			return false
		}
		return addr.Is4() && lanPrefix(l).Contains(addr)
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
