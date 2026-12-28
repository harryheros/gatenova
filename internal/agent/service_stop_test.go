package agent

import (
	"strings"
	"testing"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

func TestApplyRejectsFailedStop(t *testing.T) {
	for name, unit := range map[string]string{"ppp:wan1": pppUnit("wan1"), "dnsproxy": dnsProxyUnit, "upnp": "gatenova-upnp.service", "ssh": sshUnit, "ha": haUnit} {
		t.Run(name, func(t *testing.T) {
			a, f := newFaulty(t)
			a.applied.Components[name] = []gen.File{{Path: "/run/old-unit.conf"}}
			f.failCommand("systemctl", "stop", unit)
			_, err := a.applyLocked(a.running, false)
			if err == nil || !strings.Contains(err.Error(), unit) {
				t.Fatalf("expected stop error naming %s, got %v", unit, err)
			}
		})
	}
}

func TestUPnPStopRollback(t *testing.T) {
	a, f := newFaulty(t)
	c := a.running.Clone()
	c.UPnP.Enabled, c.UPnP.WAN, c.UPnP.LANs = true, c.WANs[0].ID, []string{c.LANs[0].ID}
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	c = c.Clone()
	c.UPnP.Enabled = false
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	f.failCommand("systemctl", "stop", "gatenova-upnp.service")
	if _, err := a.Apply(); err == nil || !a.State().Running.UPnP.Enabled {
		t.Fatalf("expected rollback, got %v", err)
	}
}

type stopProbe struct {
	liveDry
	state string
}

func (s stopProbe) Run(name string, args ...string) (string, error) {
	if name == "systemctl" && strings.Join(args, " ") == "show --property=ActiveState --value "+sshUnit {
		return s.state, nil
	}
	return s.Dry.Run(name, args...)
}
func TestStopRequiresInactive(t *testing.T) {
	for _, state := range []string{"active", "activating", "reloading", "deactivating", "", "failed", "inactive\n"} {
		a := New(stopProbe{liveDry{&Dry{Root: t.TempDir()}}, state}, "test")
		if err := a.stopUnit(sshUnit); (err == nil) != (state == "inactive\n" || state == "failed") {
			t.Errorf("state %q: %v", state, err)
		}
	}
}

type exitedService struct {
	*Dry
	unit    string
	checked bool
}

func (s *exitedService) Run(name string, args ...string) (string, error) {
	if name == "systemctl" && strings.Join(args, " ") == "show --property=ActiveState --value "+s.unit {
		s.checked = true
		return "failed\n", nil
	}
	return s.Dry.Run(name, args...)
}

// Both an exited pppd (status 5 on SIGTERM) and a crashed daemon can
// leave a failed unit after a successful stop job.
func TestDisableExitedService(t *testing.T) {
	for _, unit := range []string{pppUnit("wan1"), sshUnit, haUnit} {
		t.Run(unit, func(t *testing.T) {
			a, d := newDry(t)
			next := a.running.Clone()
			c := next.Clone()
			switch unit {
			case sshUnit:
				c.Management.SSH.Enabled = true
			case haUnit:
				c.HA = config.HA{Enabled: true, Role: config.HARolePrimary, SyncInterface: "lan", PeerAddress: "192.168.1.2", SharedSecret: "0123456789abcdef0123456789abcdef", VirtualIPs: []config.HAVirtualIP{{Interface: "lan", Address: "192.168.1.254/24"}}}
			default:
				c.WANs[0].Type = config.WANPPPoE
				c.WANs[0].PPPoE = &config.PPPoE{Username: "u", Password: "p"}
			}
			c.Normalize()
			if err := a.store.saveConfig(RunningPath, c); err != nil {
				t.Fatal(err)
			}
			if err := a.Load(); err != nil {
				t.Fatal(err)
			}
			if err := a.Boot(); err != nil {
				t.Fatal(err)
			}
			s := &exitedService{Dry: d, unit: unit}
			a.sys = s
			if err := a.SetCandidate(next); err != nil {
				t.Fatal(err)
			}
			res, err := a.Apply()
			if err != nil {
				t.Fatal(err)
			}
			if res.Confirm != nil {
				if err := a.Confirm(); err != nil {
					t.Fatal(err)
				}
			}
			if !s.checked || a.State().Degraded != nil || a.running.WANs[0].Type != config.WANDHCP || a.running.Management.SSH.Enabled || a.running.HA.Enabled {
				t.Fatal("stop state not verified or change rolled back")
			}
		})
	}
}
