package agent

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"gatenova/internal/config"
)

// A heartbeat decided a push was due before Apply acquired the lock.
// The queued push must check again when it takes its own snapshot.
func TestPendingHAPush(t *testing.T) {
	for _, finish := range []string{"confirm", "revert", "timeout", "save failure"} {
		t.Run(finish, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, f := newFaulty(t)
				c := a.running.Clone()
				c.HA = config.HA{Enabled: true, Role: config.HARolePrimary, SyncInterface: "lan", PeerAddress: "192.168.1.2", SharedSecret: "0123456789abcdef0123456789abcdef", VirtualIPs: []config.HAVirtualIP{{Interface: "lan", Address: "192.168.1.254/24"}}}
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
				gate := make(chan struct{})
				done := make(chan error, 1)
				go func() { <-gate; _, err := a.PushHASync(); done <- err }()
				next := withBlockRule(c)
				if err := a.SetCandidate(next); err != nil {
					close(gate)
					t.Fatal(err)
				}
				res, err := a.Apply()
				if err != nil || res.Confirm == nil {
					close(gate)
					t.Fatalf("apply: %v", err)
				}
				synctest.Wait()
				a.ha.mu.Lock()
				a.ha.peerHash = "behind"
				a.ha.lastSync = time.Time{}
				a.ha.mu.Unlock()
				close(gate)
				if err := <-done; !errors.Is(err, ErrConfirmPending) {
					t.Errorf("queued push: %v", err)
				}
				if st, err := a.PushHASync(); !errors.Is(err, ErrConfirmPending) || st.PeerHash != "behind" || !st.LastSync.IsZero() {
					t.Errorf("manual push: %v %+v", err, st)
				}
				want := c
				a.events.Clear()
				switch finish {
				case "confirm":
					err = a.Confirm()
					want = next
				case "save failure":
					f.failWrite(RunningPath, true)
					if a.Confirm() == nil {
						t.Fatal("save unexpectedly worked")
					}
				case "revert":
					err = a.Revert()
				case "timeout":
					time.Sleep(time.Until(res.Confirm.Deadline) + time.Second)
				}
				synctest.Wait()
				if err != nil || a.State().Confirm != nil || a.HAStatus().PeerHash != haSyncHash(want) || !hasEvent(a, LevelInfo, "Synchronized configuration to standby") {
					t.Fatalf("final sync: %v %v", err, a.events.List(6))
				}
			})
		})
	}
}
