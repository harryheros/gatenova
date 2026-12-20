package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func iptvConfig() *Config {
	c := Default([]string{"eth0", "eth1", "eth2", "eth3"})
	c.LANs[0].Devices = []string{"eth1", "eth2"}
	c.IPTV = IPTV{Enabled: true, WAN: "wan1", VLAN: 600, Port: "eth3"}
	return c
}

func TestIPTVValid(t *testing.T) {
	c := iptvConfig()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if d := c.IPTVDevice(); d != "eth0.600" {
		t.Errorf("IPTVDevice = %q", d)
	}
	// A tagged line with a different tag shares the port.
	c.WANs[0].VLAN = 10
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// Off: nothing is checked, and nothing is built.
	c.IPTV = IPTV{Port: "eth1"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.IPTVDevice() != "" {
		t.Error("IPTVDevice while off")
	}
}

func TestIPTVInvalid(t *testing.T) {
	cases := []struct {
		name, path, msg string
		mut             func(c *Config)
	}{
		{"no line", "iptv.wan", "Choose the line", func(c *Config) { c.IPTV.WAN = "" }},
		{"unknown line", "iptv.wan", "Unknown WAN", func(c *Config) { c.IPTV.WAN = "wan9" }},
		{"small MTU on a shared port", "iptv.wan", "MTU is below 1500", func(c *Config) { c.WANs[0].MTU = 1400 }},
		{"no VLAN", "iptv.vlan", "TV VLAN", func(c *Config) { c.IPTV.VLAN = 0 }},
		{"VLAN out of range", "iptv.vlan", "TV VLAN", func(c *Config) { c.IPTV.VLAN = 4095 }},
		{"same tag as the line", "iptv.vlan", "already uses VLAN 600", func(c *Config) { c.WANs[0].VLAN = 600 }},
		{"same tag as PPPoE", "iptv.vlan", "already uses VLAN 600", func(c *Config) {
			c.WANs[0].Type, c.WANs[0].PPPoE = WANPPPoE, &PPPoE{Username: "u", Password: "p", VLAN: 600}
		}},
		{"name too long", "iptv.vlan", "15 characters", func(c *Config) {
			c.WANs[0].Device = "enp1s0f0np0"
			c.IPTV.VLAN = 2010
		}},
		{"no port", "iptv.port", "Choose the port", func(c *Config) { c.IPTV.Port = "" }},
		{"bad port name", "iptv.port", "Invalid interface", func(c *Config) { c.IPTV.Port = "../x" }},
		{"line's port", "iptv.port", "used by WAN 1", func(c *Config) { c.IPTV.Port = "eth0" }},
		{"LAN port", "iptv.port", "used by LAN", func(c *Config) { c.IPTV.Port = "eth2" }},
		{"VLAN carrier", "iptv.port", "carries Guest", func(c *Config) {
			c.LANs = append(c.LANs, LAN{ID: "guest", Name: "Guest", Role: RoleGuest, VLAN: 30, Parent: "eth3",
				Address: "10.30.0.1/24", DHCP: DHCP{Enabled: true, Start: "10.30.0.100", End: "10.30.0.200"}})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := iptvConfig()
			tc.mut(c)
			c.Normalize()
			err := c.Validate()
			ve, ok := err.(*ValidationError)
			if !ok {
				t.Fatalf("want a validation error at %s, got %v", tc.path, err)
			}
			found := false
			for _, f := range ve.Errors {
				if f.Path == tc.path && strings.Contains(f.Message, tc.msg) {
					found = true
				}
			}
			if !found {
				t.Errorf("want %s %q, got %v", tc.path, tc.msg, ve.Errors)
			}
		})
	}
	// PPPoE runs its own MTU inside the session; the port keeps 1500.
	c := iptvConfig()
	c.WANs[0].Type, c.WANs[0].PPPoE, c.WANs[0].MTU = WANPPPoE, &PPPoE{Username: "u", Password: "p"}, 1400
	if err := c.Validate(); err != nil {
		t.Errorf("PPPoE MTU refused: %v", err)
	}
}

// A change to IPTV alone is a pending change: the web interface offers to
// apply only what Diff lists.
func TestIPTVDiff(t *testing.T) {
	a, b := iptvConfig(), iptvConfig()
	b.IPTV.VLAN = 601
	if d := Diff(a, b); len(d) != 1 || d[0].Text != "IPTV settings" {
		t.Errorf("Diff = %v", d)
	}
}

// Every setting appears in the pending changes: Diff compares each of the
// config's sections (a section it skipped could never be applied from the
// web interface).
func TestDiffCoversEverySection(t *testing.T) {
	src, err := os.ReadFile("diff.go")
	if err != nil {
		t.Fatal(err)
	}
	ct := reflect.TypeOf(Config{})
	for i := 0; i < ct.NumField(); i++ {
		f := ct.Field(i).Name
		if f == "Schema" {
			continue
		}
		if !strings.Contains(string(src), "a."+f) {
			t.Errorf("Diff does not compare %s", f)
		}
	}
}

// The set-top box's port is a network port, not an interface GateNova
// itself creates: its bridge, a VLAN, a PPP link, the TV bridge, WireGuard.
func TestIPTVPortIsAPort(t *testing.T) {
	for _, port := range []string{"iptv0", "eth0.600", "eth0.10", "br-lan", "wg0", "ppp-wan1"} {
		c := iptvConfig()
		if port == "ppp-wan1" {
			c.WANs[0].Type, c.WANs[0].PPPoE = WANPPPoE, &PPPoE{Username: "u", Password: "p", VLAN: 10}
		} else {
			c.WANs[0].VLAN = 10
		}
		c.IPTV.Port = port
		c.Normalize()
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "iptv.port") {
			t.Errorf("port %s accepted (%v)", port, err)
		}
	}
}

// Swapping two WANs (or LANs) is a pending change: a WAN's routing table
// and mark follow its place, and the first LAN always reaches the web UI.
func TestDiffSeesReordering(t *testing.T) {
	a := Default([]string{"eth0", "eth1", "eth2"})
	a.LANs[0].Devices = []string{"eth1"}
	a.WANs = append(a.WANs, WAN{ID: "wan2", Name: "Backup", Device: "eth2", Type: WANDHCP, Enabled: true})
	a.LANs = append(a.LANs, LAN{ID: "iot", Name: "IoT", Role: RoleIoT, VLAN: 20, Parent: "eth1", Address: "10.20.0.1/24"})
	a.Normalize()
	b := a.Clone()
	b.WANs[0], b.WANs[1] = b.WANs[1], b.WANs[0]
	if d := Diff(a, b); len(d) != 1 || d[0].Text != "Reordered WANs" || !NeedsConfirm(d) {
		t.Errorf("WANs swapped: %v", d)
	}
	b = a.Clone()
	b.LANs[0], b.LANs[1] = b.LANs[1], b.LANs[0]
	if d := Diff(a, b); len(d) != 1 || d[0].Text != "Reordered LANs" {
		t.Errorf("LANs swapped: %v", d)
	}
}
