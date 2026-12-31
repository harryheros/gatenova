package gen

import (
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"gatenova/internal/config"
)

// chainOf is the body of one chain of a ruleset.
func chainOf(t *testing.T, nft, name string) []string {
	t.Helper()
	m := regexp.MustCompile(`(?s)\tchain ` + name + ` \{\n(.*?)\n\t\}`).FindStringSubmatch(nft)
	if m == nil {
		t.Fatalf("no chain %s", name)
	}
	var out []string
	for _, l := range strings.Split(m[1], "\n") {
		out = append(out, strings.TrimSpace(l))
	}
	return out
}

func indexOf(lines []string, part string) int {
	for i, l := range lines {
		if strings.Contains(l, part) {
			return i
		}
	}
	return -1
}

// The gate has to come before everything that lets a packet through without
// looking at its way again: flow offload and open connections.
func TestKillSwitchComesFirst(t *testing.T) {
	c := loadFull(t)
	c.System.FlowOffload = true
	c.PolicyRoutes = []config.PolicyRoute{{ID: "kill", Name: "Kill", Enabled: true, Source: "192.168.1.50", Destination: "any", Protocol: "any", WAN: "wan2", Fallback: config.PolicyFallbackDrop}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	fwd := chainOf(t, RenderNft(c, nil), "forward")
	gate := indexOf(fwd, `ct mark 0x102 iifname @lan_ifs oifname != "`+c.WANs[1].IfName()+`" counter drop comment "pbr:kill-switch"`)
	if gate < 0 {
		t.Fatalf("no gate:\n%s", strings.Join(fwd, "\n"))
	}
	for _, later := range []string{"flow add @ft", "ct state vmap"} {
		if i := indexOf(fwd, later); i < gate {
			t.Errorf("%q is at %d, before the gate at %d", later, i, gate)
		}
	}
	// A route with a fallback is not held to its gateway.
	c.PolicyRoutes[0].Fallback = config.PolicyFallbackDefault
	if nft := RenderNft(c, nil); strings.Contains(nft, "pbr:kill-switch") {
		t.Error("a route that may fall back is held to its gateway")
	}
}

// A policy route without a fallback keeps blocking when its gateway is
// switched off. Before, its rule went away with the gateway.
func TestPolicyDropOutlivesItsGateway(t *testing.T) {
	c := loadFull(t)
	c.PolicyRoutes = []config.PolicyRoute{
		{ID: "kill", Name: "Kill", Enabled: true, Source: "192.168.1.50", Destination: "any", Protocol: "any", WAN: "wan2", Fallback: config.PolicyFallbackDrop},
		{ID: "soft", Name: "Soft", Enabled: true, Source: "192.168.1.51", Destination: "any", Protocol: "any", WAN: "wan2", Fallback: config.PolicyFallbackDefault},
	}
	c.WANs[1].Enabled = false
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	nft := RenderNft(c, nil)
	pr := chainOf(t, nft, "policy_routes")
	if len(pr) != 1 || pr[0] != `ip saddr 192.168.1.50 counter drop comment "pbr:kill:drop"` {
		t.Errorf("policy routes to a gateway that is off: %q", pr)
	}
	if indexOf(chainOf(t, nft, "forward"), `ct mark 0x102 iifname @lan_ifs counter drop comment "pbr:kill-switch"`) < 0 {
		t.Error("connections from before may leave by another line")
	}
}

func TestPolicyStray(t *testing.T) {
	c := loadFull(t)
	c.PolicyRoutes = []config.PolicyRoute{
		{ID: "off", Name: "Off", Source: "any", Destination: "any", Protocol: "any", WAN: "wan1", Fallback: config.PolicyFallbackDrop},
		{ID: "web", Name: "Web", Enabled: true, Source: "192.168.1.50", Destination: "any", Protocol: "tcp", DestPort: "443", WAN: "wan3", Fallback: config.PolicyFallbackDefault},
		{ID: "kill", Name: "Kill", Enabled: true, Source: "192.168.1.50", Destination: "any", Protocol: "any", WAN: "wan2", Fallback: config.PolicyFallbackDrop},
	}
	c.Normalize()
	dst := netip.MustParseAddr("203.0.113.9")
	for _, tc := range []struct {
		name, src string
		port      int
		mark      uint32
		want      bool
	}{
		{"on the ordinary line from before", "192.168.1.50", 80, 1, true},
		{"on the right line, but not held to it", "192.168.1.50", 80, 2, true},
		{"held to its gateway", "192.168.1.50", 80, 0x102, false},
		{"where an earlier route sent it", "192.168.1.50", 443, 3, false},
		{"covered by the earlier route, on another line", "192.168.1.50", 443, 1, true},
		{"another device", "192.168.1.51", 80, 1, false},
	} {
		if got := PolicyStray(c, "tcp", netip.MustParseAddr(tc.src), dst, tc.port, tc.mark); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}
