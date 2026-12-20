package gen

import (
	"path/filepath"
	"strings"
	"testing"

	"gatenova/internal/config"
)

func networkdFiles(t *testing.T, c *config.Config) (map[string]string, *Output) {
	t.Helper()
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	nd := map[string]string{}
	for _, f := range out.Components["networkd"] {
		nd[filepath.Base(f.Path)] = f.Content
	}
	return nd, out
}

func wantIn(t *testing.T, name, unit string, want ...string) {
	t.Helper()
	if unit == "" {
		t.Errorf("%s not written", name)
		return
	}
	for _, s := range want {
		if !strings.Contains(unit, s+"\n") {
			t.Errorf("%s missing %q:\n%s", name, s, unit)
		}
	}
}

func wantNotIn(t *testing.T, name, unit string, not ...string) {
	t.Helper()
	for _, s := range not {
		if strings.Contains(unit, s) {
			t.Errorf("%s must not have %q:\n%s", name, s, unit)
		}
	}
}

// A tagged DHCP or static line runs on the VLAN device; the port only
// carries the tag (and the MAC override and room for jumbo frames).
func TestTaggedWAN(t *testing.T) {
	c := config.Default([]string{"enp1s0", "enp2s0"})
	w := &c.WANs[0]
	w.VLAN, w.MAC, w.MTU = 10, "02:11:22:33:44:55", 9000
	nd, out := networkdFiles(t, c)
	wantIn(t, "port", nd["10-gn-enp1s0.network"], "Name=enp1s0", "MACAddress=02:11:22:33:44:55", "MTUBytes=9000", "DHCP=no", "VLAN=enp1s0.10")
	wantIn(t, "netdev", nd["10-gn-enp1s0.10.netdev"], "Name=enp1s0.10", "Kind=vlan", "Id=10")
	line := nd["10-gn-enp1s0.10.network"]
	wantIn(t, "line", line, "Name=enp1s0.10", "MTUBytes=9000", "DHCP=yes", "RouteTable=101")
	wantNotIn(t, "line", line, "MACAddress")
	if p := out.WANs[0]; p.IfName != "enp1s0.10" || p.Lower != "enp1s0.10" {
		t.Errorf("plan = %s over %s", p.IfName, p.Lower)
	}
	nft := out.Components["nft"][0].Content
	if !strings.Contains(nft, `"enp1s0.10"`) {
		t.Error("tagged line missing from the firewall's interfaces")
	}

	// A smaller MTU stays on the line; the port keeps the standard size.
	w.MTU = 1400
	nd, _ = networkdFiles(t, c)
	wantNotIn(t, "port", nd["10-gn-enp1s0.network"], "MTUBytes")
	wantIn(t, "line", nd["10-gn-enp1s0.10.network"], "MTUBytes=1400")

	w.Type, w.Static = config.WANStatic, &config.Static{Address: "203.0.113.10/24", Gateway: "203.0.113.1"}
	nd, _ = networkdFiles(t, c)
	wantIn(t, "static line", nd["10-gn-enp1s0.10.network"], "Name=enp1s0.10", "Address=203.0.113.10/24", "Gateway=203.0.113.1")
	wantNotIn(t, "port", nd["10-gn-enp1s0.network"], "\nAddress=")
}

func TestTaggedPPPoE(t *testing.T) {
	c := config.Default([]string{"enp1s0", "enp2s0"})
	w := &c.WANs[0]
	w.Type, w.PPPoE, w.MAC = config.WANPPPoE, &config.PPPoE{Username: "u", Password: "p", VLAN: 7}, "02:11:22:33:44:55"
	nd, out := networkdFiles(t, c)
	wantIn(t, "port", nd["10-gn-enp1s0.network"], "Name=enp1s0", "MACAddress=02:11:22:33:44:55", "VLAN=enp1s0.7")
	wantIn(t, "netdev", nd["10-gn-enp1s0.7.netdev"], "Name=enp1s0.7", "Id=7")
	wantIn(t, "vlan", nd["10-gn-enp1s0.7.network"], "Name=enp1s0.7", "DHCP=no")
	wantNotIn(t, "vlan", nd["10-gn-enp1s0.7.network"], "MACAddress")
	if ppp := out.Components["ppp:wan1"][0].Content; !strings.Contains(ppp, "nic-enp1s0.7\n") || !strings.Contains(ppp, "ifname ppp-wan1\n") {
		t.Errorf("pppd options:\n%s", ppp)
	}

	// Untagged: one unit on the port, with the MAC override.
	w.PPPoE.VLAN = 0
	nd, _ = networkdFiles(t, c)
	wantIn(t, "port", nd["10-gn-enp1s0.network"], "Name=enp1s0", "MACAddress=02:11:22:33:44:55", "DHCP=no")
	wantNotIn(t, "port", nd["10-gn-enp1s0.network"], "VLAN=")
	for name := range nd {
		if strings.HasSuffix(name, ".netdev") && strings.HasPrefix(name, "10-gn-enp1s0") {
			t.Errorf("untagged PPPoE created %s", name)
		}
	}
}

func withIPTV(c *config.Config, vlan int, port string) {
	c.IPTV = config.IPTV{Enabled: true, WAN: c.WANs[0].ID, VLAN: vlan, Port: port}
}

// IPTV: the TV VLAN on the line's port and the set-top box's port join a
// bridge without an address. The TV VLAN rides on whatever unit the port
// already has: the line itself when untagged, the port's carrier unit when
// the line is tagged, a bare one when the line is disabled.
func TestIPTVBridge(t *testing.T) {
	c := config.Default([]string{"enp1s0", "enp2s0", "enp3s0"})
	c.LANs[0].Devices = []string{"enp2s0"}
	withIPTV(c, 600, "enp3s0")
	nd, out := networkdFiles(t, c)
	wantIn(t, "line", nd["10-gn-enp1s0.network"], "Name=enp1s0", "DHCP=yes", "VLAN=enp1s0.600")
	wantIn(t, "tv netdev", nd["10-gn-enp1s0.600.netdev"], "Name=enp1s0.600", "Kind=vlan", "Id=600")
	wantIn(t, "bridge netdev", nd["10-gn-iptv0.netdev"], "Name=iptv0", "Kind=bridge", "STP=no", "MulticastSnooping=no")
	wantIn(t, "tv member", nd["10-gn-enp1s0.600.network"], "Name=enp1s0.600", "Bridge=iptv0")
	wantIn(t, "set-top box port", nd["10-gn-enp3s0.network"], "Name=enp3s0", "Bridge=iptv0")
	br := nd["30-gn-iptv0.network"]
	wantIn(t, "bridge", br, "Name=iptv0", "LinkLocalAddressing=no", "IPv6AcceptRA=no", "DHCP=no")
	wantNotIn(t, "bridge", br, "Address=", "IPv6SendRA", "DHCPServer")
	// VLAN= belongs in the line's [Network] section, before [DHCPv4].
	line := nd["10-gn-enp1s0.network"]
	if strings.Index(line, "VLAN=enp1s0.600") > strings.Index(line, "[DHCPv4]") {
		t.Errorf("VLAN= outside [Network]:\n%s", line)
	}
	// The firewall proper knows nothing of the TV traffic (the bridge
	// table, which keeps GateNova off it, comes after; see below).
	nft := out.Components["nft"][0].Content
	nft = nft[:strings.Index(nft, "table bridge gatenova")]
	for _, s := range []string{"iptv0", "enp1s0.600", `"enp3s0"`} {
		if strings.Contains(nft, s) {
			t.Errorf("firewall mentions %s", s)
		}
	}
	for _, f := range out.Components["dnsmasq"] {
		if strings.Contains(f.Content, "iptv0") || strings.Contains(f.Content, "enp3s0") {
			t.Errorf("dnsmasq serves the TV bridge:\n%s", f.Content)
		}
	}

	// Tagged line: the port's carrier unit carries both VLANs.
	c.WANs[0].VLAN = 10
	nd, _ = networkdFiles(t, c)
	wantIn(t, "port", nd["10-gn-enp1s0.network"], "VLAN=enp1s0.10", "VLAN=enp1s0.600")
	wantNotIn(t, "line", nd["10-gn-enp1s0.10.network"], "VLAN=")

	// PPPoE, untagged: the Ethernet unit carries the TV VLAN.
	c.WANs[0].VLAN = 0
	c.WANs[0].Type, c.WANs[0].PPPoE = config.WANPPPoE, &config.PPPoE{Username: "u", Password: "p"}
	nd, _ = networkdFiles(t, c)
	wantIn(t, "pppoe port", nd["10-gn-enp1s0.network"], "Name=enp1s0", "VLAN=enp1s0.600")

	// The line disabled: TV keeps working on a bare carrier unit.
	c.WANs[0].Enabled = false
	c.WANs = append(c.WANs, config.WAN{ID: "wan2", Name: "LTE", Device: "enp4s0", Type: config.WANDHCP, Enabled: true})
	nd, _ = networkdFiles(t, c)
	port := nd["10-gn-enp1s0.network"]
	wantIn(t, "carrier", port, "Name=enp1s0", "DHCP=no", "VLAN=enp1s0.600")
	wantNotIn(t, "carrier", port, "\nAddress=", "DHCP=yes")

	// Off: nothing of it is written.
	c.IPTV.Enabled = false
	nd, _ = networkdFiles(t, c)
	for name := range nd {
		if strings.Contains(name, "iptv0") || strings.Contains(name, ".600") || strings.Contains(name, "enp3s0") {
			t.Errorf("IPTV off but %s written", name)
		}
	}
}

// GateNova drops what the TV bridge hands it, and only that: the rule
// names the bridge's two ports, and is gone with IPTV off.
func TestIPTVFirewall(t *testing.T) {
	c := config.Default([]string{"enp1s0", "enp2s0", "enp3s0"})
	c.LANs[0].Devices = []string{"enp2s0"}
	withIPTV(c, 600, "enp3s0")
	_, out := networkdFiles(t, c)
	nft := out.Components["nft"][0].Content
	if !strings.Contains(nft, "table bridge gatenova {") || !strings.Contains(nft, `iifname { "enp1s0.600", "enp3s0" } counter drop`) {
		t.Errorf("TV bridge not dropped on the way in:\n%s", nft[strings.Index(nft, "table bridge"):])
	}
	c.IPTV.Enabled = false
	_, out = networkdFiles(t, c)
	nft = out.Components["nft"][0].Content
	if strings.Contains(nft, "table bridge gatenova {") || !strings.Contains(nft, "delete table bridge gatenova\n") {
		t.Error("IPTV off: the bridge table should be removed and not rebuilt")
	}
}
