package config

import (
	"strings"
	"testing"
)

// The web interface reads every list as an array; a null one kept the DHCP
// page from opening after the console's "Set the LAN address" saved an
// empty list of static mappings as null.
func TestNoListIsNull(t *testing.T) {
	src := strings.ReplaceAll(string(Default([]string{"eth0", "eth1"}).Marshal()), "[]", "null")
	if !strings.Contains(src, `"static_leases": null`) {
		t.Fatal("test input should have null lists")
	}
	c, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if out := string(c.Marshal()); strings.Contains(out, "null") {
		i := strings.Index(out, "null")
		t.Errorf("null left after Parse: ...%s...", out[max(0, i-60):i+4])
	}
	c.LANs[0].DHCP.StaticLeases = nil
	c.Normalize()
	if c.LANs[0].DHCP.StaticLeases == nil {
		t.Error("Normalize left a nil list")
	}
}

// A router taken back to an older version from the boot menu reads the
// settings a newer version saved: what it does not know is left out (and
// reported), the rest still loads.
func TestOlderVersionReadsNewerSettings(t *testing.T) {
	src := string(Default([]string{"eth0", "eth1"}).Marshal())
	src = strings.Replace(src, `"dhcp": {`, `"dhcp": {
      "future_option": true,`, 1)
	src = strings.Replace(src, `"schema": 1,`, `"schema": 1,
  "ssh": {"enabled": true},`, 1)
	c, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("settings from a newer version did not load: %v", err)
	}
	if c.LANs[0].Address != "192.168.1.1/24" {
		t.Error("known settings were not read")
	}
	got := strings.Join(Unknown([]byte(src)), " ")
	if got != "lans[0].dhcp.future_option ssh" {
		t.Errorf("unknown settings = %q", got)
	}
	if u := Unknown(Default(nil).Marshal()); len(u) != 0 {
		t.Errorf("the factory settings have unknown fields: %v", u)
	}
}

// Every connection type can be tagged. A PPPoE line keeps its tag in its
// PPPoE settings, where a version before 1.3.0 reads it after a rollback
// from the boot menu; a tag sent for it at the top level moves there.
func TestWANVLAN(t *testing.T) {
	c := Default([]string{"eth0", "eth1"})
	w := &c.WANs[0]
	if w.LowerDevice() != "eth0" || w.IfName() != "eth0" {
		t.Fatalf("untagged = %s/%s", w.LowerDevice(), w.IfName())
	}
	w.VLAN = 10
	if w.LowerDevice() != "eth0.10" || w.IfName() != "eth0.10" {
		t.Errorf("tagged DHCP = %s/%s, want eth0.10", w.LowerDevice(), w.IfName())
	}
	w.Type, w.PPPoE = WANPPPoE, &PPPoE{Username: "u", Password: "p"}
	c.Normalize()
	if w.VLAN != 0 || w.PPPoE.VLAN != 10 {
		t.Errorf("PPPoE tag not moved: vlan=%d pppoe.vlan=%d", w.VLAN, w.PPPoE.VLAN)
	}
	if w.LowerDevice() != "eth0.10" || w.IfName() != "ppp-wan1" {
		t.Errorf("tagged PPPoE = %s/%s", w.LowerDevice(), w.IfName())
	}
	if !strings.Contains(string(c.Marshal()), `"vlan": 10`) {
		t.Error("PPPoE tag not saved")
	}
	// A PPPoE block left behind by a type change does not tag a DHCP line.
	w.Type = WANDHCP
	if w.Tag() != 0 {
		t.Errorf("DHCP line tagged by leftover PPPoE settings: %d", w.Tag())
	}
}
