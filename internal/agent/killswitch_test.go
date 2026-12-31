package agent

import (
	"strings"
	"testing"

	"gatenova/internal/config"
)

// A new policy route without a fallback closes the connections it covers
// that began on another line; one with a fallback leaves them.
func TestCloseStray(t *testing.T) {
	a, sys := pausedAgent(t)
	plain := a.running.Clone()
	route := func(fallback string) *config.Config {
		c := plain.Clone()
		c.PolicyRoutes = []config.PolicyRoute{{ID: "pr", Name: "Kill", Enabled: true, Source: "192.168.1.60", Destination: "any", Protocol: "any", WAN: "wan1", Fallback: fallback}}
		c.Normalize()
		return c
	}
	a.running = route(config.PolicyFallbackDrop)
	a.closeStray()
	if _, del := sys.take(); len(del) != 1 || !strings.Contains(del[0], "-s 192.168.1.60 -d 198.51.100.10") {
		t.Errorf("closed %q", del)
	}
	a.running = route(config.PolicyFallbackDefault)
	a.closeStray()
	if _, del := sys.take(); len(del) != 0 {
		t.Errorf("a route with a fallback closed %q", del)
	}
}

// Listing every connection costs time, so it is done only when a change can
// have left some on the wrong line.
func TestStrayPossible(t *testing.T) {
	base := config.Default([]string{"eth0", "eth1"})
	base.PolicyRoutes = []config.PolicyRoute{{ID: "pr", Name: "Kill", Enabled: true, Source: "192.168.1.60", Destination: "any", Protocol: "any", WAN: "wan1", Fallback: config.PolicyFallbackDrop}}
	base = base.Clone()
	for name, tc := range map[string]struct {
		change func(*config.Config)
		want   bool
	}{
		"nothing":        {func(*config.Config) {}, false},
		"another device": {func(c *config.Config) { c.PolicyRoutes[0].Source = "192.168.1.61" }, true},
		"line off":       {func(c *config.Config) { c.WANs[0].Enabled = false }, true},
		"tunnel":         {func(c *config.Config) { c.WireGuard.Enabled = !c.WireGuard.Enabled }, true},
		"DNS":            {func(c *config.Config) { c.DNS.Servers = append(c.DNS.Servers, "192.0.2.53") }, false},
		"fallback":       {func(c *config.Config) { c.PolicyRoutes[0].Fallback = config.PolicyFallbackDefault }, false},
		"route off":      {func(c *config.Config) { c.PolicyRoutes[0].Enabled = false }, false},
	} {
		next := base.Clone()
		tc.change(next)
		if got := strayPossible(base, next); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if strayPossible(nil, base) {
		t.Error("there is nothing from before at the first start")
	}
}
