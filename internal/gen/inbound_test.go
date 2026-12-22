package gen

import (
	"reflect"
	"strings"
	"testing"

	"gatenova/internal/config"
)

// InboundAllowed names what the settings let in from the internet: with
// nothing, what wan_guard blocks would be dropped anyway, and the country
// page says so.
func TestInboundAllowedNamesEachWayIn(t *testing.T) {
	c := extrasFull(t) // full.json's port forwards and WAN rules, WireGuard, UPnP
	if got := InboundAllowed(c); !reflect.DeepEqual(got, []string{"port_forwards", "wireguard", "upnp", "wan_rules"}) {
		t.Errorf("InboundAllowed = %v", got)
	}
	if got := InboundAllowed(config.Default([]string{"enp1s0", "enp2s0", "enp3s0"})); len(got) != 0 {
		t.Errorf("a new install lets in %v", got)
	}
}

// closed turns off every way in that InboundAllowed knows.
func closed(c *config.Config) *config.Config {
	o := c.Clone()
	for i := range o.PortForwards {
		o.PortForwards[i].Enabled = false
	}
	o.WireGuard.Enabled = false
	o.UPnP.Enabled = false
	for i, r := range o.Firewall.Rules {
		if o.FindWAN(r.Interface) != nil {
			o.Firewall.Rules[i].Enabled = false
		}
	}
	return o
}

// wanAccepts are the ruleset's lines that accept new traffic arriving on a
// WAN, other than the DHCP client's answers.
func wanAccepts(c *config.Config, rs string) []string {
	var wanIfs, wanChains []string
	for _, w := range c.EnabledWANs() {
		wanIfs = append(wanIfs, q(w.IfName()))
		wanChains = append(wanChains, "chain rules_"+w.ID+" {")
	}
	var out []string
	inWAN := false
	for _, line := range strings.Split(rs, "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "chain ") {
			inWAN = false
			for _, ch := range wanChains {
				inWAN = inWAN || s == ch
			}
			continue
		}
		if !strings.Contains(s, " accept") || strings.Contains(s, "DHCPv4 client") || strings.Contains(s, "DHCPv6 client") {
			continue
		}
		onWAN := inWAN || strings.Contains(s, "iifname @wan_ifs") || strings.Contains(s, "ct status dnat")
		for _, ifn := range wanIfs {
			onWAN = onWAN || strings.Contains(s, "iifname "+ifn)
		}
		if onWAN {
			out = append(out, s)
		}
	}
	return out
}

// Every rule that lets new traffic in from a WAN is one InboundAllowed names: with
// those off, a ruleset with every other feature on accepts nothing new on a
// WAN. A feature that opens a way in without being added to InboundAllowed fails
// here.
func TestInboundAllowedCoversEveryWANAccept(t *testing.T) {
	c := extrasFull(t)
	c.Firewall.ThreatFeeds = config.ThreatFeeds{Enabled: true, Malware: true, Scanners: true}
	c.HA = allFeatures(t).HA
	off := closed(c)
	if got := InboundAllowed(off); len(got) != 0 {
		t.Fatalf("InboundAllowed = %v with every way in off", got)
	}
	if lines := wanAccepts(off, RenderNft(off, &NftState{})); len(lines) > 0 {
		t.Errorf("accepted on a WAN, not named by InboundAllowed:\n%s", strings.Join(lines, "\n"))
	}
	for name, open := range map[string]func(*config.Config){
		"port_forwards": func(o *config.Config) { o.PortForwards[0].Enabled = true },
		"wireguard":     func(o *config.Config) { o.WireGuard.Enabled = true },
		"upnp":          func(o *config.Config) { o.UPnP.Enabled = true },
		"wan_rules": func(o *config.Config) {
			for i, r := range o.Firewall.Rules {
				if o.FindWAN(r.Interface) != nil && r.Action == config.ActPass {
					o.Firewall.Rules[i].Enabled = true
				}
			}
		},
	} {
		o := closed(c)
		open(o)
		if got := InboundAllowed(o); !reflect.DeepEqual(got, []string{name}) {
			t.Errorf("%s: InboundAllowed = %v", name, got)
		}
		if len(wanAccepts(o, RenderNft(o, &NftState{}))) == 0 {
			t.Errorf("%s: no accept on a WAN, so the test cannot see it", name)
		}
	}
}
