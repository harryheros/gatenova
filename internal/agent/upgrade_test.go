package agent

import (
	"strings"
	"testing"

	"gatenova/internal/config"
)

// A High Availability config that 1.1.0 accepted, with a virtual IP in the
// DHCP range (192.168.1.20-250 by default): 1.2.0 refuses it for edits,
// but the router must still start with it after the update.
func TestUpgradeKeepsRunningWithHAAddressInDHCPRange(t *testing.T) {
	d := &Dry{Root: t.TempDir()}
	a := New(d, "test")
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	c := a.running.Clone()
	c.HA = config.HA{
		Enabled: true, Role: config.HARolePrimary, VirtualRouterID: 51, Priority: 120,
		SyncInterface: "lan", PeerAddress: "192.168.1.2", SyncPort: 9443,
		SharedSecret: "0123456789abcdef0123456789abcdef",
		VirtualIPs:   []config.HAVirtualIP{{Interface: "lan", Address: "192.168.1.200/24"}},
	}
	if err := a.store.saveConfig(RunningPath, c); err != nil {
		t.Fatal(err)
	}
	b := New(d, "test")
	if err := b.Load(); err != nil {
		t.Fatalf("the router does not start with settings an earlier version accepted: %v", err)
	}
	if err := b.Boot(); err != nil {
		t.Fatalf("Boot failed with settings an earlier version accepted: %v", err)
	}
	if b.applied == nil {
		t.Fatal("Boot left applied state nil for a saved-valid HA upgrade config")
	}
	warned := false
	for _, e := range b.events.List(100) {
		if strings.Contains(e.Text, "DHCP range") {
			warned = true
		}
	}
	if !warned {
		t.Error("no event asks for the virtual IP to be moved out of the DHCP range")
	}
	st := b.Status()
	hasHealthWarn := false
	for _, ch := range st.Health.Checks {
		if ch.ID == "config" && ch.Level == HealthWarning && strings.Contains(ch.Detail, "DHCP range") {
			hasHealthWarn = true
		}
	}
	if !hasHealthWarn {
		t.Errorf("health summary missing config warning check: %+v", st.Health)
	}
	if err := b.SetCandidate(b.running.Clone()); err == nil {
		t.Error("an edit kept the virtual IP in the DHCP range")
	}
}
