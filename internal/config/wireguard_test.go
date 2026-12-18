package config

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func b64hex(t *testing.T, h string) string {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// RFC 7748 section 6.1 (Alice).
func TestWGPublicKeyVector(t *testing.T) {
	priv := b64hex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	want := b64hex(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	got, err := WGPublicKey(priv)
	if err != nil || got != want {
		t.Fatalf("WGPublicKey = %q, %v; want %q", got, err, want)
	}
	if _, err := WGPublicKey("not-a-key"); err == nil {
		t.Error("garbage key accepted")
	}
}

func TestGenerateWGKey(t *testing.T) {
	priv, pub, err := GenerateWGKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(priv)
	if len(raw) != 32 || raw[0]&7 != 0 || raw[31]&128 != 0 || raw[31]&64 == 0 {
		t.Errorf("private key not clamped: %x", raw)
	}
	if p2, _ := WGPublicKey(priv); p2 != pub {
		t.Error("public key does not match private key")
	}
	if p, _, _ := GenerateWGKey(); p == priv {
		t.Error("two keys are equal")
	}
}

func wgConfig(t *testing.T) *Config {
	t.Helper()
	c := twoLAN()
	key := func() string {
		_, pub, err := GenerateWGKey()
		if err != nil {
			t.Fatal(err)
		}
		return pub
	}
	priv, _, _ := GenerateWGKey()
	c.WireGuard = WireGuard{Enabled: true, ListenPort: 51820, PrivateKey: priv, Address: "10.66.0.1/24", Role: RoleTrusted,
		Peers: []WGPeer{
			{ID: "phone", Name: "Phone", Enabled: true, Kind: PeerDevice, PublicKey: key(), Address: "10.66.0.2/32"},
			{ID: "office", Name: "Office", Enabled: true, Kind: PeerSite, PublicKey: key(), Address: "10.66.0.3/32",
				Networks: []string{"172.16.10.0/24"}, Endpoint: "office.example.com:51820", Keepalive: 25},
		}}
	c.Normalize()
	return c
}

func TestWireGuardIsValid(t *testing.T) {
	c := wgConfig(t)
	c.Management.AllowLANs = append(c.Management.AllowLANs, WGID)
	if errs := fieldErrors(t, c); len(errs) != 0 {
		t.Fatalf("valid WireGuard rejected: %v", errs)
	}
}

func TestWireGuardValidation(t *testing.T) {
	cases := []struct {
		name string
		edit func(c *Config)
		path string
	}{
		{"bad private key", func(c *Config) { c.WireGuard.PrivateKey = "abc" }, "wireguard.private_key"},
		{"port 0", func(c *Config) { c.WireGuard.ListenPort = 0 }, "wireguard.listen_port"},
		{"subnet overlaps a LAN", func(c *Config) { c.WireGuard.Address = "192.168.1.200/24" }, "wireguard.address"},
		{"guest role", func(c *Config) { c.WireGuard.Role = RoleGuest }, "wireguard.role"},
		{"bad peer key", func(c *Config) { c.WireGuard.Peers[0].PublicKey = "x" }, "wireguard.peers[0].public_key"},
		{"duplicate peer key", func(c *Config) { c.WireGuard.Peers[1].PublicKey = c.WireGuard.Peers[0].PublicKey }, "wireguard.peers[1].public_key"},
		{"router's own key as peer", func(c *Config) {
			c.WireGuard.Peers[0].PublicKey, _ = WGPublicKey(c.WireGuard.PrivateKey)
		}, "wireguard.peers[0].public_key"},
		{"bad preshared key", func(c *Config) { c.WireGuard.Peers[0].PresharedKey = "short" }, "wireguard.peers[0].preshared_key"},
		{"address outside tunnel", func(c *Config) { c.WireGuard.Peers[0].Address = "10.67.0.2/32" }, "wireguard.peers[0].address"},
		{"address is the router", func(c *Config) { c.WireGuard.Peers[0].Address = "10.66.0.1/32" }, "wireguard.peers[0].address"},
		{"duplicate address", func(c *Config) { c.WireGuard.Peers[1].Address = "10.66.0.2/32" }, "wireguard.peers[1].address"},
		{"device without address", func(c *Config) { c.WireGuard.Peers[0].Address = "" }, "wireguard.peers[0].address"},
		{"site without networks", func(c *Config) { c.WireGuard.Peers[1].Networks = nil }, "wireguard.peers[1].networks"},
		{"site network overlaps a LAN", func(c *Config) { c.WireGuard.Peers[1].Networks = []string{"192.168.0.0/16"} }, "wireguard.peers[1].networks[0]"},
		{"bad endpoint", func(c *Config) { c.WireGuard.Peers[1].Endpoint = "office.example.com" }, "wireguard.peers[1].endpoint"},
		{"keepalive too long", func(c *Config) { c.WireGuard.Peers[1].Keepalive = 5000 }, "wireguard.peers[1].keepalive"},
		{"unknown kind", func(c *Config) { c.WireGuard.Peers[0].Kind = "laptop" }, "wireguard.peers[0].kind"},
		{"duplicate peer id", func(c *Config) { c.WireGuard.Peers[1].ID = "phone" }, "wireguard.peers[1].id"},
		{"no name", func(c *Config) { c.WireGuard.Peers[0].Name = " " }, "wireguard.peers[0].name"},
		{"LAN may not take the VPN id", func(c *Config) { c.LANs[1].ID = WGID }, "lans[1].id"},
		{"web UI over a disabled VPN", func(c *Config) {
			c.WireGuard.Enabled = false
			c.Management.AllowLANs = append(c.Management.AllowLANs, WGID)
		}, "management.allow_lans[1]"},
		{"rule on a disabled VPN", func(c *Config) {
			c.WireGuard.Enabled = false
			c.Firewall.Rules = append(c.Firewall.Rules, Rule{ID: "r1", Interface: WGID, Enabled: true, Action: ActPass, Source: "any", Destination: "any"})
			c.Normalize()
		}, "firewall.rules[0].interface"},
	}
	for _, tc := range cases {
		c := wgConfig(t)
		tc.edit(c)
		if _, ok := fieldErrors(t, c)[tc.path]; !ok {
			t.Errorf("%s: no error at %s (got %v)", tc.name, tc.path, fieldErrors(t, c))
		}
	}
}

// A disabled tunnel may keep half-finished peers; nothing is checked.
func TestDisabledWireGuardIsNotChecked(t *testing.T) {
	c := Default([]string{"eth0", "eth1"})
	c.WireGuard.Peers = []WGPeer{{ID: "x", Name: "", Kind: PeerDevice}}
	if errs := fieldErrors(t, c); len(errs) != 0 {
		t.Fatalf("disabled WireGuard checked: %v", errs)
	}
	if c.WireGuard.ListenPort != 51820 || c.WireGuard.Address == "" {
		t.Errorf("defaults not filled: %+v", c.WireGuard)
	}
}

func TestWireGuardDiff(t *testing.T) {
	a := wgConfig(t)
	b := a.Clone()
	b.WireGuard.Peers = append(b.WireGuard.Peers, WGPeer{ID: "laptop", Name: "Laptop", Enabled: true, Kind: PeerDevice})
	ch := Diff(a, b)
	if len(ch) != 1 || ch[0].Section != "peer" || ch[0].Text != `Added VPN peer "Laptop"` {
		t.Fatalf("peer diff = %+v", ch)
	}
	if NeedsConfirm(ch) {
		t.Error("adding a peer should not need confirmation")
	}
	b = a.Clone()
	b.WireGuard.ListenPort = 51821
	ch = Diff(a, b)
	if len(ch) != 1 || ch[0].Section != "vpn" || !NeedsConfirm(ch) {
		t.Fatalf("settings diff = %+v", ch)
	}
}

// The UI needs the router's public key before the tunnel is applied.
func TestNormalizeDerivesPublicKey(t *testing.T) {
	c := wgConfig(t)
	want, _ := WGPublicKey(c.WireGuard.PrivateKey)
	if c.WireGuard.PublicKey != want {
		t.Errorf("public key %q, want %q", c.WireGuard.PublicKey, want)
	}
	c.WireGuard.PrivateKey = "broken"
	c.Normalize()
	if c.WireGuard.PublicKey != "" {
		t.Error("stale public key kept for a broken private key")
	}
}
