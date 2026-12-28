package agent

import (
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestStaleConfirmation(t *testing.T) {
	for _, mode := range []string{"deadline", "late", "timer first", "restore failed"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, f := newFaulty(t)
				c := a.State().Running
				if err := a.SetCandidate(withBlockRule(c)); err != nil {
					t.Fatal(err)
				}
				r, err := a.Apply()
				if err != nil || r.Confirm == nil {
					t.Fatal(err)
				}
				a.mu.Lock()
				p := a.pending
				if mode != "timer first" {
					p.timer.Stop()
				}
				a.mu.Unlock()
				time.Sleep(time.Until(p.deadline))
				if mode == "late" {
					time.Sleep(time.Second)
				}
				synctest.Wait()
				if mode == "restore failed" {
					f.failCommand("nft", "-f")
				}
				w := httptest.NewRecorder()
				a.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/v1/confirm", nil))
				s := a.State()
				if w.Code < 400 || s.Confirm != nil || len(s.Running.Firewall.Rules) != len(c.Firewall.Rules) || len(s.Changes) == 0 {
					t.Errorf("status %d, pending %v, changes %d", w.Code, s.Confirm, len(s.Changes))
				}
				if mode == "restore failed" {
					if s.Degraded == nil || strings.Contains(w.Body.String(), "rolled back") {
						t.Errorf("false recovery: %.160s", w.Body.String())
					}
				} else if !strings.Contains(w.Body.String(), "rolled back") {
					t.Errorf("message %.160s", w.Body.String())
				}
				synctest.Wait()
			})
		})
	}
}
