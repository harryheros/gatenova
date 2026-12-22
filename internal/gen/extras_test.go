package gen

import (
	"path/filepath"
	"strings"
	"testing"

	"gatenova/internal/config"
)

func extrasFull(t *testing.T) *config.Config {
	t.Helper()
	c := wgFull(t) // LAN br-lan 192.168.1.0/24, IoT eth5, guest VLAN, tunnel 10.66.0.0/24
	c.Routes = []config.Route{
		{ID: "lab", Enabled: true, Destination: "10.50.0.0/16", Gateway: "192.168.1.2"},
		{ID: "iotlab", Enabled: true, Destination: "10.51.0.0/16", Gateway: "10.20.0.9"},
		{ID: "off", Enabled: false, Destination: "10.52.0.0/16", Gateway: "192.168.1.3"},
	}
	c.UPnP = config.UPnP{Enabled: true, WAN: "wan2", LANs: []string{"lan", "iot"}}
	c.Firewall.Countries = config.Countries{Enabled: true, Mode: config.CountryAllow, Codes: []string{"DE"}, Outbound: true}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestStaticRoutes(t *testing.T) {
	out, err := Render(extrasFull(t))
	if err != nil {
		t.Fatal(err)
	}
	nd := map[string]string{}
	for _, f := range out.Components["networkd"] {
		nd[filepath.Base(f.Path)] = f.Content
	}
	if s := nd["30-gn-br-lan.network"]; !strings.Contains(s, "[Route]\nDestination=10.50.0.0/16\nGateway=192.168.1.2") {
		t.Errorf("LAN route missing:\n%s", s)
	}
	if s := nd["30-gn-eth5.network"]; !strings.Contains(s, "[Route]\nDestination=10.51.0.0/16\nGateway=10.20.0.9") {
		t.Errorf("IoT route missing:\n%s", s)
	}
	if strings.Contains(strings.Join(fileContents(out.Components["networkd"]), ""), "10.52.0.0") {
		t.Error("disabled route rendered")
	}
}

func TestUPnP(t *testing.T) {
	out, err := Render(extrasFull(t))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range out.Components["upnp"] {
		files[filepath.Base(f.Path)] = f.Content
	}
	conf := files["miniupnpd.conf"]
	for _, want := range []string{
		"ext_ifname=eth1\n", "listening_ip=br-lan\n", "listening_ip=eth5\n", "enable_natpmp=yes\n", "secure_mode=yes\n",
		"http_port=5000\n", "upnp_table_name=gatenova_upnp\n", "upnp_nat_table_name=gatenova_upnp\n",
		"allow 1024-65535 192.168.1.0/24 1024-65535\n", "allow 1024-65535 10.20.0.0/24 1024-65535\n",
		"deny 0-65535 0.0.0.0/0 0-65535\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("miniupnpd.conf missing %q:\n%s", want, conf)
		}
	}
	if !strings.Contains(files["upnp.nft"], "table inet gatenova_upnp {") || !strings.Contains(files["upnp.nft"], "type nat hook prerouting priority dstnat") {
		t.Errorf("upnp.nft:\n%s", files["upnp.nft"])
	}
	nft := out.Components["nft"][0].Content
	for _, want := range []string{
		`iifname "eth1" oifname { "br-lan", "eth5" } ct status dnat accept comment "UPnP mappings"`,
		`iifname { "br-lan", "eth5" } udp dport { 1900, 5351 } accept comment "UPnP, NAT-PMP"`,
		`iifname { "br-lan", "eth5" } tcp dport 5000 accept comment "UPnP"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	c := extrasFull(t)
	c.UPnP.Enabled = false
	out, _ = Render(c)
	if len(out.Components["upnp"]) != 0 || strings.Contains(out.Components["nft"][0].Content, "UPnP") {
		t.Error("UPnP rendered while off")
	}
}
