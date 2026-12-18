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
