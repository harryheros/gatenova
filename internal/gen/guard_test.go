package gen

import (
	"strings"
	"testing"

	"gatenova/internal/config"
)

// New connections from the internet with a source that cannot be genuine
// (spoofed, reserved, private) are dropped before any port forward or user
// rule sees them; traffic the router itself asked for (DHCP replies,
// established connections) is not affected.
func TestWANGuard(t *testing.T) {
	c := config.Default([]string{"eth0", "eth1"})
	c.PortForwards = append(c.PortForwards, config.PortForward{ID: "pf1", Name: "nas", Enabled: true, Protocol: "tcp",
		ExternalPort: "8443", InternalIP: "192.168.1.10", Source: "any", WAN: "wan1"})
	out := RenderNft(c, &NftState{WANNets4: []string{"192.168.0.0/24"}, WANNets6: []string{"2001:db8:1::/64"}})

	chain := func(name string) string {
		i := strings.Index(out, "chain "+name+" {")
		if i < 0 {
			t.Fatalf("no chain %s", name)
		}
		return out[i : i+strings.Index(out[i:], "\n\t}")]
	}
	in, fwd, guard := chain("input"), chain("forward"), chain("wan_guard")
	before := func(ch, a, b string) {
		t.Helper()
		ia, ib := strings.Index(ch, a), strings.Index(ch, b)
		if ia < 0 || ib < 0 || ia > ib {
			t.Errorf("%q must come before %q", a, b)
		}
	}
	before(in, "ct state vmap", "jump wan_guard")
	before(in, `comment "DHCPv4 client"`, "jump wan_guard")
	before(in, "jump wan_guard", "jump rules_wan1")
	before(fwd, "ct state vmap", "jump wan_guard")
	before(fwd, "jump wan_guard", `comment "forward:pf1"`)
	for _, want := range []string{
		"ip saddr @lan_nets4 counter drop",
		"ip saddr { 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/4, 240.0.0.0/4 }",
		"ip hdrlength != 5 ip protocol != igmp",
		`iifname "eth0" ip saddr @private4 ip saddr != @wan_nets4 counter drop`,
		`iifname "eth0" ip6 saddr fc00::/7 ip6 saddr != @wan_nets6 counter drop`,
	} {
		if !strings.Contains(guard, want) {
			t.Errorf("wan_guard lacks %q:\n%s", want, guard)
		}
	}
	// The line's own network starts out exempt; the agent keeps it current.
	if !strings.Contains(out, "set wan_nets4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { 192.168.0.0/24 }") {
		t.Error("wan_nets4 not seeded with the WAN's network")
	}
	if !strings.Contains(out, "elements = { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 }") {
		t.Error("private4 does not list the private, shared and link-local ranges")
	}

	// Allowed per line, e.g. behind a larger private network.
	c.WANs[0].AllowPrivate = true
	if out := RenderNft(c, &NftState{}); strings.Contains(out, "ip saddr @private4") {
		t.Error("private sources still dropped on a line that allows them")
	}
}
