package gen

import (
	"path/filepath"
	"strings"
	"testing"

	"gatenova/internal/config"
)

const (
	testWGPriv = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=" // RFC 7748 Alice
	testPeer1  = "3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=" // RFC 7748 Bob (public)
	testPeer2  = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	testPSK    = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
)

func wgFull(t *testing.T) *config.Config {
	t.Helper()
	c := loadFull(t)
	c.WireGuard = config.WireGuard{Enabled: true, ListenPort: 51820, PrivateKey: testWGPriv, Address: "10.66.0.1/24", Role: config.RoleTrusted,
		Peers: []config.WGPeer{
			{ID: "phone", Name: "Phone", Enabled: true, Kind: config.PeerDevice, PublicKey: testPeer1, PresharedKey: testPSK, Address: "10.66.0.2/32"},
			{ID: "office", Name: "Office", Enabled: true, Kind: config.PeerSite, PublicKey: testPeer2, Address: "10.66.0.3/32",
				Networks: []string{"172.16.10.0/24"}, Endpoint: "office.example.com:51820", Keepalive: 25},
			{ID: "old", Name: "Old laptop", Enabled: false, Kind: config.PeerDevice, PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Address: "10.66.0.9/32"},
		}}
	c.Management.AllowLANs = append(c.Management.AllowLANs, config.WGID)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWireGuardRenders(t *testing.T) {
	out, err := Render(wgFull(t))
	if err != nil {
		t.Fatal(err)
	}
	var netdev, network File
	for _, f := range out.Components["networkd"] {
		switch filepath.Base(f.Path) {
		case "10-gn-wg0.netdev":
			netdev = f
		case "30-gn-wg0.network":
			network = f
		}
	}
	// The netdev carries keys: readable by networkd only.
	if netdev.Mode != 0o640 || netdev.Group != "systemd-network" {
		t.Errorf("netdev mode %o group %q", netdev.Mode, netdev.Group)
	}
	for _, want := range []string{
		"Name=wg0\nKind=wireguard", "PrivateKey=" + testWGPriv, "ListenPort=51820", "RouteTable=main",
		"[WireGuardPeer]\nPublicKey=" + testPeer1 + "\nPresharedKey=" + testPSK + "\nAllowedIPs=10.66.0.2/32",
		"PublicKey=" + testPeer2 + "\nAllowedIPs=10.66.0.3/32,172.16.10.0/24\nEndpoint=office.example.com:51820\nPersistentKeepalive=25",
	} {
		if !strings.Contains(netdev.Content, want) {
			t.Errorf("netdev missing %q:\n%s", want, netdev.Content)
		}
	}
	if strings.Contains(netdev.Content, "AAAAAAAA") {
		t.Error("disabled peer rendered")
	}
	if !strings.Contains(network.Content, "Address=10.66.0.1/24") {
		t.Errorf("network:\n%s", network.Content)
	}

	nft := out.Components["nft"][0].Content
	for _, want := range []string{
		`iifname @wan_ifs udp dport 51820 accept comment "WireGuard"`,
		`"wg0" : jump rules_wg`,
		`oifname "vl-guest" counter drop comment "policy:guest-isolated:wg"`,
		`counter accept comment "policy:trusted:wg"`,
		`10.66.0.0/24`, `172.16.10.0/24`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	i := strings.Index(nft, "set mgmt_ifs {")
	if !strings.Contains(nft[i:i+120], `"wg0"`) {
		t.Error("web UI not reachable over the VPN although allowed")
	}
	i = strings.Index(nft, "set lan_ifs {")
	if !strings.Contains(nft[i:i+160], `"wg0"`) {
		t.Error("wg0 missing from lan_ifs")
	}
	if dns := out.Components["dns"][0].Content; !strings.Contains(dns, `"10.66.0.1:53"`) || !strings.Contains(dns, `"10.66.0.0/24"`) {
		t.Error("dnsnova does not answer on the WireGuard tunnel")
	}
}

func TestWireGuardOffRendersNothing(t *testing.T) {
	c := loadFull(t)
	out, _ := Render(c)
	for _, f := range out.Components["networkd"] {
		if strings.Contains(f.Path, "wg0") {
			t.Errorf("unexpected %s", f.Path)
		}
	}
	if nft := out.Components["nft"][0].Content; strings.Contains(nft, "wg0") || strings.Contains(nft, "WireGuard") {
		t.Error("ruleset mentions WireGuard while it is off")
	}
}

func TestWireGuardGatewayPolicyRoute(t *testing.T) {
	c := wgFull(t)
	c.WireGuard.Peers[1].Networks = []string{"0.0.0.0/0"}
	c.PolicyRoutes = []config.PolicyRoute{{
		ID:          "pr-vpn",
		Name:        "Route LAN via WireGuard",
		Enabled:     true,
		Source:      "lan-net",
		Destination: "any",
		Protocol:    "any",
		WAN:         config.WGID,
		Fallback:    config.PolicyFallbackDrop,
	}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("valid WireGuard gateway PBR rejected: %v", err)
	}
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	var netdev string
	for _, f := range out.Components["networkd"] {
		if filepath.Base(f.Path) == "10-gn-wg0.netdev" {
			netdev = f.Content
		}
	}
	if !strings.Contains(netdev, "AllowedIPs=10.66.0.3/32,0.0.0.0/0\nRouteTable=150") {
		t.Errorf("exit peer missing RouteTable=150:\n%s", netdev)
	}
	nft := out.Components["nft"][0].Content
	for _, want := range []string{
		"0x40 : 0x40",
		`meta mark set 0x140 ct mark set meta mark map @wan_up ct mark != 0 return comment "pbr:pr-vpn"`,
		`counter drop comment "pbr:pr-vpn:drop"`,
		`oifname "wg0" meta nfproto ipv4 masquerade comment "WireGuard gateway NAT"`,
		`oifname "wg0" ct mark { 0x40, 0x140 } counter accept comment "policy:internet-only:guest"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	if strings.Contains(nft, "0.0.0.0/0") {
		t.Error("0.0.0.0/0 leaked into nftables lan_nets4 set")
	}
	downMap := PolicyWANMap(c, map[string]bool{"wan1": true, config.WGID: false})
	if !strings.Contains(downMap, "0x40 : 0x0") {
		t.Errorf("expected wg0 down map entry 0x40 : 0x0, got %q", downMap)
	}
}
