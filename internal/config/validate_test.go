package config

import (
	"errors"
	"strings"
	"testing"
)

func fieldErrors(t *testing.T, c *Config) map[string]string {
	t.Helper()
	err := c.Validate()
	out := map[string]string{}
	if err == nil {
		return out
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("Validate returned %T, want *ValidationError", err)
	}
	for _, e := range ve.Errors {
		out[e.Path] = e.Message
	}
	return out
}

func TestDefaultIsValid(t *testing.T) {
	c := Default([]string{"eth0", "eth1"})
	if errs := fieldErrors(t, c); len(errs) != 0 {
		t.Fatalf("default config invalid: %v", errs)
	}
}

// A zone that looks right but does not exist would leave the router with a
// dangling /etc/localtime, so it must be rejected up front.
func TestTimezoneMustExist(t *testing.T) {
	for tz, ok := range map[string]bool{
		"UTC":                  true,
		"Asia/Taipei":          true,
		"America/Los_Angeles":  true,
		"America/Indiana/Knox": true,
		"Etc/GMT+8":            true,
		"Mars/Phobos":          false,
		"Asia/Nowhere":         false,
		"Local":                false,
		"../etc/passwd":        false,
		"":                     false,
	} {
		c := Default([]string{"eth0", "eth1"})
		c.System.Timezone = tz
		_, bad := fieldErrors(t, c)["system.timezone"]
		if bad == ok {
			t.Errorf("timezone %q: accepted=%v, want %v", tz, !bad, ok)
		}
	}
}

func twoLAN() *Config {
	c := Default([]string{"eth0", "eth1", "eth2"})
	c.LANs = append(c.LANs, LAN{ID: "guest", Name: "Guest", Role: RoleGuest, VLAN: 30, Parent: "eth1",
		Address: "10.30.0.1/24", DHCP: DHCP{Enabled: true, Start: "10.30.0.100", End: "10.30.0.200", LeaseHours: 4}})
	c.Normalize()
	return c
}

func TestVLANNetworkIsValid(t *testing.T) {
	c := twoLAN()
	if errs := fieldErrors(t, c); len(errs) != 0 {
		t.Fatalf("guest VLAN rejected: %v", errs)
	}
	if got := c.LANs[1].IfName(); got != "vl-guest" {
		t.Errorf("IfName = %q, want vl-guest", got)
	}
	if c.LANs[0].Role != RoleTrusted {
		t.Errorf("default role = %q, want trusted", c.LANs[0].Role)
	}
}

func TestVLANValidation(t *testing.T) {
	cases := []struct {
		name string
		edit func(c *Config)
		path string
	}{
		{"id too high", func(c *Config) { c.LANs[1].VLAN = 4095 }, "lans[1].vlan"},
		{"parent missing", func(c *Config) { c.LANs[1].Parent = "" }, "lans[1].parent"},
		{"parent is a WAN port", func(c *Config) { c.LANs[1].Parent = "eth0" }, "lans[1].parent"},
		{"ports and VLAN at once", func(c *Config) { c.LANs[1].Devices = []string{"eth2"} }, "lans[1].devices"},
		{"parent without VLAN id", func(c *Config) { c.LANs[1].VLAN = 0 }, "lans[1].parent"},
		{"duplicate VLAN on a port", func(c *Config) {
			d := c.LANs[1]
			d.ID, d.Name, d.Address = "guest2", "Guest 2", "10.31.0.1/24"
			d.DHCP = DHCP{}
			c.LANs = append(c.LANs, d)
		}, "lans[2].vlan"},
		{"unknown role", func(c *Config) { c.LANs[1].Role = "dmz" }, "lans[1].role"},
		{"first network must stay trusted", func(c *Config) { c.LANs[0].Role = RoleGuest }, "lans[0].role"},
		{"web UI from a guest network", func(c *Config) {
			c.Management.AllowLANs = append(c.Management.AllowLANs, "guest")
		}, "management.allow_lans[1]"},
	}
	for _, tc := range cases {
		c := twoLAN()
		tc.edit(c)
		if _, ok := fieldErrors(t, c)[tc.path]; !ok {
			t.Errorf("%s: no error at %s (got %v)", tc.name, tc.path, fieldErrors(t, c))
		}
	}
}

func TestDHCPDNSServers(t *testing.T) {
	for _, tc := range []struct {
		dns  []string
		want string // a word of the error, or "" when valid
	}{
		{nil, ""},
		{[]string{"10.0.0.53", "2001:db8::53"}, ""},
		{[]string{"dns.example"}, "not an IP"},
		{[]string{"127.0.0.1"}, "cannot be"},
		{[]string{"fe80::1"}, "cannot be"},
		{[]string{"0.0.0.0"}, "cannot be"},
		{[]string{"10.0.0.53", "10.0.0.53"}, "twice"},
		{[]string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"}, "At most 4"},
	} {
		c := Default([]string{"eth0", "eth1"})
		c.LANs[0].DHCP.DNS = tc.dns
		err := c.Validate()
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%v: %v", tc.dns, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%v: got %v, want an error with %q", tc.dns, err, tc.want)
		}
	}
	// What the router hands out, split by family.
	v4, v6 := DHCP{DNS: []string{"10.0.0.53", "2001:db8::53"}}.DNSServers()
	if len(v4) != 1 || len(v6) != 1 {
		t.Errorf("DNSServers: %v %v", v4, v6)
	}
}

func TestSecurityInjectionAndHardeningValidation(t *testing.T) {
	// IPv6 zone IDs can carry newlines and inject config directives; reject everywhere.
	inject := "fe80::1%eth0\nconf-script=/bin/sh"
	cases := []struct {
		name string
		edit func(c *Config)
		path string
	}{
		{"dns.servers zone injection", func(c *Config) {
			c.DNS.Upstream = DNSCustom
			c.DNS.Servers = []string{inject}
		}, "dns.servers[0]"},
		{"dns.hosts zone injection", func(c *Config) {
			c.DNS.Hosts = []HostEntry{{Name: "evil.lan", IP: inject}}
		}, "dns.hosts[0].ip"},
		{"dns.encrypted tls zone injection", func(c *Config) {
			c.DNS.Upstream = DNSEncrypted
			c.DNS.Encrypted.Provider = EncCustom
			c.DNS.Encrypted.Servers = []string{"tls://fe80::1%eth0"}
		}, "dns.encrypted.servers[0]"},
		{"alias host zone injection", func(c *Config) {
			c.Firewall.Aliases = []Alias{{Name: "bad", Type: AliasHosts, Values: []string{inject}}}
		}, "firewall.aliases[0].values[0]"},
		{"static wan dns zone injection", func(c *Config) {
			c.WANs[0].Type = WANStatic
			c.WANs[0].Static = &Static{Address: "203.0.113.10/24", Gateway: "203.0.113.1", DNS: []string{inject}}
		}, "wans[0].static.dns[0]"},
		{"lan parent path traversal", func(c *Config) {
			c.LANs = append(c.LANs, LAN{ID: "v1", Name: "V1", Role: RoleGuest, VLAN: 10, Parent: "../../etc/evil",
				Address: "10.10.0.1/24", DHCP: DHCP{Enabled: false}})
		}, "lans[1].parent"},
		{"reserved https port 80", func(c *Config) {
			c.Management.HTTPSPort = 80
		}, "management.https_port"},
		{"duplicate allow_lans", func(c *Config) {
			c.Management.AllowLANs = []string{"lan", "lan"}
		}, "management.allow_lans[1]"},
		{"duplicate ipv6 subnet id", func(c *Config) {
			c.LANs = append(c.LANs, LAN{ID: "iot", Name: "IoT", Role: RoleIoT, VLAN: 20, Parent: "eth1",
				Address: "10.20.0.1/24", IPv6: LANIPv6{Enabled: true, SubnetID: 0}})
		}, "lans[1].ipv6.subnet_id"},
		{"dhcp range includes router ip", func(c *Config) {
			c.LANs[0].DHCP.Start = "192.168.1.1"
			c.LANs[0].DHCP.End = "192.168.1.50"
		}, "lans[0].dhcp.start"},
		{"dhcp end broadcast address", func(c *Config) {
			c.LANs[0].DHCP.End = "192.168.1.255"
		}, "lans[0].dhcp.end"},
		{"multicast mac rejected", func(c *Config) {
			c.WANs[0].MAC = "01:00:5e:00:00:01"
		}, "wans[0].mac"},
		{"pppoe lower device exceeds 15 chars", func(c *Config) {
			c.WANs[0].Device = "enp1s0f0np0"
			c.WANs[0].Type = WANPPPoE
			c.WANs[0].PPPoE = &PPPoE{Username: "u", Password: "p", VLAN: 2010}
		}, "wans[0].pppoe.vlan"},
		{"dhcp lower device exceeds 15 chars", func(c *Config) {
			c.WANs[0].Device = "enp1s0f0np0"
			c.WANs[0].VLAN = 2010
		}, "wans[0].vlan"},
		{"wan vlan out of range", func(c *Config) {
			c.WANs[0].VLAN = 4095
		}, "wans[0].vlan"},
	}
	for _, tc := range cases {
		c := Default([]string{"eth0", "eth1"})
		tc.edit(c)
		if errs := fieldErrors(t, c); errs[tc.path] == "" {
			t.Errorf("%s: expected error at %s, got %v", tc.name, tc.path, errs)
		}
	}
	// Single-NIC machine named eth1 must still produce a valid default config.
	if errs := fieldErrors(t, Default([]string{"eth1"})); len(errs) != 0 {
		t.Errorf("Default([eth1]) invalid: %v", errs)
	}
}

func TestPolicyRouteValidationAndDiff(t *testing.T) {
	c := Default([]string{"eth0", "eth1", "eth2"})
	c.WANs = append(c.WANs, WAN{
		ID: "wan2", Name: "WAN 2", Device: "eth1", Type: WANDHCP, Enabled: true, Priority: 2, Weight: 1,
	})
	c.LANs[0].Devices = []string{"eth2"}
	c.Firewall.Aliases = []Alias{
		{Name: "v6only", Type: AliasHosts, Values: []string{"2001:db8::1"}},
		{Name: "servers", Type: AliasHosts, Values: []string{"192.168.1.20"}},
	}
	c.PolicyRoutes = []PolicyRoute{
		{ID: "pr-1", Name: "Servers via WAN 2", Enabled: true, Source: "alias:servers", Destination: "any", Protocol: "tcp", DestPort: "443", WAN: "wan2", Fallback: PolicyFallbackDrop},
		{ID: "pr-2", Name: "LAN fallback", Enabled: true, Source: "lan-net", Destination: "1.1.1.0/24", Protocol: "any", WAN: "wan1", Fallback: PolicyFallbackDefault},
	}
	if errs := fieldErrors(t, c); len(errs) != 0 {
		t.Fatalf("valid policy routes failed: %v", errs)
	}

	// Reorder diff must report reorder.
	c2 := *c
	c2.PolicyRoutes = []PolicyRoute{c.PolicyRoutes[1], c.PolicyRoutes[0]}
	changes := Diff(c, &c2)
	if len(changes) != 1 || changes[0].Section != "policy_route" || changes[0].Text != "Reordered policy routes" {
		t.Errorf("unexpected reorder diff: %+v", changes)
	}
	if NeedsConfirm(changes) {
		t.Error("policy route reorder should not require confirm")
	}

	badCases := []struct {
		name string
		edit func(*PolicyRoute)
		path string
	}{
		{"unknown wan", func(p *PolicyRoute) { p.WAN = "wan9" }, "policy_routes[0].wan"},
		{"bad fallback", func(p *PolicyRoute) { p.Fallback = "bogus" }, "policy_routes[0].fallback"},
		{"port on icmp", func(p *PolicyRoute) { p.Protocol = "icmp"; p.DestPort = "80" }, "policy_routes[0].dest_port"},
		{"ipv6 only alias", func(p *PolicyRoute) { p.Source = "alias:v6only" }, "policy_routes[0].source"},
		{"ipv6 literal dest", func(p *PolicyRoute) { p.Destination = "2001:db8::1" }, "policy_routes[0].destination"},
		{"empty name", func(p *PolicyRoute) { p.Name = "   " }, "policy_routes[0].name"},
	}
	for _, tc := range badCases {
		cc := *c
		cc.PolicyRoutes = []PolicyRoute{c.PolicyRoutes[0]}
		tc.edit(&cc.PolicyRoutes[0])
		if errs := fieldErrors(t, &cc); errs[tc.path] == "" {
			t.Errorf("%s: expected error at %s, got %v", tc.name, tc.path, errs)
		}
	}
}

// A VLAN rides on the interface that carries its port: two networks with
// one tag on two ports of the same bridge would be the same VLAN on that
// bridge, which the second could never get.
func TestVLANTagOncePerBridge(t *testing.T) {
	c := Default([]string{"eth0", "eth1", "eth2"}) // LAN: br-lan of eth1 and eth2
	for i, port := range []string{"eth1", "eth2"} {
		id := []string{"cams", "iot"}[i]
		c.LANs = append(c.LANs, LAN{ID: id, Name: id, Role: RoleIoT, VLAN: 20, Parent: port,
			Address: []string{"10.20.0.1/24", "10.21.0.1/24"}[i]})
	}
	c.Normalize()
	var ve *ValidationError
	if err := c.Validate(); !errors.As(err, &ve) || !strings.Contains(err.Error(), "VLAN 20 on br-lan is already used by cams") {
		t.Fatalf("got %v", err)
	}
	// A router that already ran such settings still starts with them.
	if err := c.ValidateSaved(); err != nil {
		t.Errorf("saved settings refused: %v", err)
	}
	c.LANs[2].VLAN = 21
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}
