package gen

import (
	"net/netip"

	"gatenova/internal/config"
)

// PolicyStrict is added to the connection mark of policy routes whose
// fallback is to drop. The routing rules look at the lowest byte only; the
// firewall uses the bit to hold such a connection to its gateway.
const PolicyStrict = 0x100

// policyStrictGate holds the connections of policy routes that may not
// fall back to their gateway: while its route is missing, or before a
// failure is noticed, the packets would otherwise take the next line.
func policyStrictGate(w func(int, string, ...any), c *config.Config) {
	seen := map[int]bool{}
	for i := range c.PolicyRoutes {
		pr := &c.PolicyRoutes[i]
		mark, dev, up := policyTarget(c, pr)
		if !pr.Enabled || pr.Fallback != config.PolicyFallbackDrop || mark == 0 || seen[mark] {
			continue
		}
		seen[mark] = true
		way := ""
		if up {
			way = "oifname != " + q(dev) + " "
		}
		w(2, "ct mark 0x%x iifname @lan_ifs %scounter drop comment \"pbr:kill-switch\"", PolicyStrict|mark, way)
	}
}

// policyTarget is the mark and device of a policy route's gateway, and
// whether it is switched on. The mark is 0 when there is no such gateway.
func policyTarget(c *config.Config, pr *config.PolicyRoute) (mark int, dev string, on bool) {
	if pr.WAN == config.WGID {
		return WGPolicyMark, config.WGIfName, c.WireGuard.Enabled
	}
	idx := c.WANIndex(pr.WAN)
	if idx < 0 {
		return 0, "", false
	}
	return idx + 1, c.WANs[idx].IfName(), c.WANs[idx].Enabled
}

// PolicyStray says whether an open connection is on a way that a policy
// route without a fallback does not allow it: it is covered by one, and its
// mark is neither that route's nor that of a route before it in the list.
func PolicyStray(c *config.Config, proto string, src, dst netip.Addr, dport int, ctMark uint32) bool {
	if !src.Is4() {
		return false // policy routes are for IPv4
	}
	m := &matchCtx{c: c, src: src, dst: dst}
	for i := range c.PolicyRoutes {
		pr := &c.PolicyRoutes[i]
		mark, _, _ := policyTarget(c, pr)
		if !pr.Enabled || mark == 0 || !protoMatches(pr.Protocol, proto) ||
			!m.endpoint(pr.Source, src, true) || !m.endpoint(pr.Destination, dst, false) ||
			pr.DestPort != "" && !matchPortSpec(c, pr.DestPort, dport) {
			continue
		}
		if pr.Fallback == config.PolicyFallbackDrop {
			return ctMark != uint32(PolicyStrict|mark)
		}
		if ctMark == uint32(mark) {
			return false
		}
	}
	return false
}
