package gen

import (
	"strings"
	"testing"

	"gatenova/internal/config"
)

// Country blocking sits in the WAN guard, after the threat feeds: it only
// sees new connections from the internet, never replies to connections
// LAN devices made. Blocking the way out as well stops LAN devices from
// starting connections to those countries.
func TestCountryBlocking(t *testing.T) {
	chain := func(out, name string) string {
		i := strings.Index(out, "chain "+name+" {")
		if i < 0 {
			t.Fatalf("no chain %s", name)
		}
		return out[i : i+strings.Index(out[i:], "\n\t}")]
	}
	c := config.Default([]string{"eth0", "eth1"})
	c.Firewall.ThreatFeeds = config.ThreatFeeds{Enabled: true, Malware: true}
	c.Firewall.Countries = config.Countries{Enabled: true, Mode: config.CountryBlock, Codes: []string{"RU"}, Outbound: true}
	out := RenderNft(c, &NftState{})
	for _, set := range []string{"set country_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge", "set country_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\tauto-merge"} {
		if !strings.Contains(out, set) {
			t.Errorf("missing %q", set)
		}
	}
	guard, fwd, in := chain(out, "wan_guard"), chain(out, "forward"), chain(out, "input")
	for _, want := range []string{
		`ip saddr @country_v4 ` + defaultDropLogRate + ` log prefix "gn:country " level info`,
		`ip saddr @country_v4 counter drop comment "country:in"`,
		`ip6 saddr @country_v6 counter drop comment "country:in"`,
	} {
		if !strings.Contains(guard, want) {
			t.Errorf("WAN guard lacks %q", want)
		}
	}
	if strings.Index(guard, `"threat-feed:in"`) > strings.Index(guard, `"country:in"`) {
		t.Error("country blocking must come after the threat feeds")
	}
	for _, want := range []string{
		`iifname @lan_ifs ip daddr @country_v4 counter drop comment "country:out"`,
		`iifname @lan_ifs ip6 daddr @country_v6 counter drop comment "country:out"`,
	} {
		if !strings.Contains(fwd, want) {
			t.Errorf("forward lacks %q", want)
		}
	}
	if strings.Index(fwd, "ct state vmap") > strings.Index(fwd, `"country:out"`) {
		t.Error("country blocking must not touch established connections")
	}
	if strings.Contains(in, "country") {
		t.Error("the way out is blocked in forward only: nothing on GateNova itself is in a country")
	}

	// Allowing only some countries: everything else is dropped, except
	// private and link-local sources (an ISP's modem, a management
	// network on the WAN side), and nothing is blocked on the way out.
	c.Firewall.Countries = config.Countries{Enabled: true, Mode: config.CountryAllow, Codes: []string{"DE"}, Outbound: true}
	out = RenderNft(c, &NftState{})
	guard, fwd = chain(out, "wan_guard"), chain(out, "forward")
	for _, want := range []string{
		`ip saddr != @country_v4 ip saddr != @private4 counter drop comment "country:in"`,
		`ip6 saddr != @country_v6 ip6 saddr != { fc00::/7, fe80::/10 } counter drop comment "country:in"`,
	} {
		if !strings.Contains(guard, want) {
			t.Errorf("WAN guard lacks %q", want)
		}
	}
	if strings.Contains(fwd, "country") {
		t.Error("allowing only some countries blocks nothing on the way out")
	}

	// Off, or with no country chosen: no sets and no rules.
	for _, cb := range []config.Countries{{Enabled: false, Codes: []string{"RU"}}, {Enabled: true, Codes: []string{}}} {
		c.Firewall.Countries = cb
		if out := RenderNft(c, &NftState{}); strings.Contains(out, "country") {
			t.Errorf("%+v: rules mention countries", cb)
		}
	}
}
