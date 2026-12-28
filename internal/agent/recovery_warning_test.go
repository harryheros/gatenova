package agent

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"

	"gatenova/internal/config"
)

func checkRecovery(t *testing.T, a *Agent, want string) {
	t.Helper()
	rr := httptest.NewRecorder()
	a.Handler().ServeHTTP(rr, httptest.NewRequest("POST", "/v1/reapply", nil))
	var state struct {
		Warning string `json:"recovery_warning"`
	}
	if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &state) != nil || a.State().Degraded != nil {
		t.Fatalf("unexpected hard failure: %d %s", rr.Code, rr.Body)
	}
	if !strings.Contains(state.Warning, want) || (want == "") != (state.Warning == "") {
		t.Errorf("warning %q, wanted %q", state.Warning, want)
	}
	if hasEvent(a, LevelSuccess, "Saved settings loaded again") != (want == "") {
		t.Error("incorrect success event")
	}
	found := false
	for _, c := range a.Status().Health.Checks {
		if c.ID == "settings" && c.Level == HealthWarning && strings.Contains(c.Detail, want) {
			found = true
		}
	}
	if found != (want != "") {
		t.Errorf("health warning=%v for %q", found, want)
	}
}

func TestRecoveryWarning(t *testing.T) {
	for _, feature := range []string{"Traffic shaping", "Scheduled rules", "Paused devices", "Routing rules", "Country lists"} {
		t.Run(feature, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, f := newFaulty(t)
				c := a.running.Clone()
				switch feature {
				case "Traffic shaping":
					c = withQoS(c)
					f.failCommand("tc", "qdisc", "replace")
				case "Scheduled rules":
					c = scheduledConfig()
					f.failCommand("nft", "-f", "-")
				case "Paused devices":
					mac := "02:00:00:00:00:01"
					a.pause.list[mac] = pauseEntry{MAC: mac}
					f.failCommand("nft", "-f", "-")
				case "Routing rules":
					f.failCommand("ip", "-4", "rule", "add")
				case "Country lists":
					writeSnapshot(t, f.Root, testSnapshot())
					c.Firewall.Countries = config.Countries{Enabled: true, Mode: config.CountryBlock, Codes: []string{"RU"}}
					a.sys = &listProbe{Dry: f.Dry, rejectLists: true}
				}
				if err := a.store.saveConfig(RunningPath, c); err != nil {
					t.Fatal(err)
				}
				if err := a.Load(); err != nil {
					t.Fatal(err)
				}
				if err := a.Boot(); err != nil {
					t.Fatal(err)
				}
				a.events.Clear()
				checkRecovery(t, a, feature)
				f.failCommand()
				a.sys = f
				checkRecovery(t, a, "")
				synctest.Wait()
			})
		})
	}
}

func TestRecoveryWarningSurvivesRollback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, f := newFaulty(t)
		c := withQoS(a.running)
		if err := a.store.saveConfig(RunningPath, c); err != nil {
			t.Fatal(err)
		}
		if err := a.Load(); err != nil {
			t.Fatal(err)
		}
		if err := a.Boot(); err != nil {
			t.Fatal(err)
		}
		if err := a.SetCandidate(withBlockRule(c)); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Apply(); err != nil {
			t.Fatal(err)
		}
		f.failCommand("tc", "qdisc", "replace")
		if err := a.Revert(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		b, _ := json.Marshal(a.State())
		if !strings.Contains(string(b), "recovery_warning") || a.State().Degraded != nil {
			t.Fatal("rollback lost optional warning")
		}
		next := a.State().Running.Clone()
		next.DNS.Upstream, next.DNS.Servers = "custom", []string{"9.9.9.9"}
		if err := a.SetCandidate(next); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Apply(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		checkRecovery(t, a, "Traffic shaping")
		f.failCommand("nft", "-f")
		if a.Reapply("") == nil || a.State().Degraded == nil {
			t.Fatal("core failure hidden by optional warning")
		}
		f.failCommand("tc", "qdisc", "replace")
		checkRecovery(t, a, "Traffic shaping")
	})
}
