package agent

import (
	"os"
	"strings"
	"testing"
	"testing/synctest"

	"gatenova/internal/config"
)

type cleanupDisk struct {
	*Dry
	blocked map[string]bool
	calls   map[string]int
}

func (d *cleanupDisk) Remove(path string) error {
	d.calls[path]++
	if d.blocked[path] {
		return os.ErrPermission
	}
	return d.Dry.Remove(path)
}

func TestCleanupRetry(t *testing.T) {
	for _, mode := range []string{"next apply", "reapply", "rollback", "recreate"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, d := newDry(t)
				disk := &cleanupDisk{d, map[string]bool{}, map[string]int{}}
				a.sys = disk
				orig := a.State().Running
				ppp := orig.Clone()
				ppp.WANs[0].Type = config.WANPPPoE
				ppp.WANs[0].PPPoE = &config.PPPoE{Username: "u", Password: "p"}
				apply := func(c *config.Config, keep bool) {
					t.Helper()
					if err := a.SetCandidate(c); err != nil {
						t.Fatal(err)
					}
					r, err := a.Apply()
					if err != nil {
						t.Fatal(err)
					}
					if keep && r.Confirm != nil {
						if err := a.Confirm(); err != nil {
							t.Fatal(err)
						}
					}
					synctest.Wait()
				}
				apply(ppp, true)
				for name, files := range a.applied.Components {
					for _, f := range files {
						if strings.HasPrefix(name, "ppp:") || name == "networkd" && strings.Contains(f.Path, ppp.WANs[0].IfName()+".network") {
							disk.blocked[f.Path] = true
						}
					}
				}
				if len(disk.blocked) == 0 {
					t.Fatal("missing PPP files")
				}
				apply(orig, mode != "rollback")
				for path := range disk.blocked {
					if disk.calls[path] != 1 || !strings.Contains(a.State().RecoveryWarning, path) || a.State().Degraded != nil {
						t.Errorf("unreported %s: %q", path, a.State().RecoveryWarning)
					}
				}
				dns := func() {
					c := a.State().Running.Clone()
					c.DNS.Upstream, c.DNS.Servers = "custom", []string{"9.9.9.9"}
					apply(c, true)
				}
				keep := mode == "rollback" || mode == "recreate"
				if mode == "rollback" {
					if err := a.Revert(); err != nil {
						t.Fatal(err)
					}
				} else if keep {
					apply(ppp, true)
				}
				if mode == "next apply" {
					c := orig.Clone()
					c.System.Timezone = "Europe/Paris"
					apply(c, true)
					if a.State().RecoveryWarning == "" {
						t.Error("warning lost after second failure")
					}
				}
				d.Log = nil
				for path := range disk.blocked {
					disk.blocked[path] = false
				}
				if mode == "reapply" {
					if err := a.Reapply(""); err != nil {
						t.Fatal(err)
					}
				} else {
					dns()
				}
				synctest.Wait()
				if w := a.State().RecoveryWarning; w != "" {
					t.Error(w)
				}
				for path := range disk.blocked {
					_, err := d.ReadFile(path)
					if keep && (err != nil || disk.calls[path] != 1) || !keep && !os.IsNotExist(err) {
						t.Errorf("path %s, attempts %d, read %v", path, disk.calls[path], err)
					}
					if !keep && strings.HasSuffix(path, ".network") && !strings.Contains(strings.Join(d.Log, "\n"), "networkctl reload") {
						t.Error("no reload after cleanup")
					}
				}
			})
		})
	}
}
