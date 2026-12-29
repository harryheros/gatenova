package agent

import (
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"gatenova/internal/config"
)

// faulty is a dry system that fails what the test asks for: writing a
// file, or running a command whose words start with a given prefix.
type faulty struct {
	*Dry
	mu      sync.Mutex
	files   map[string]bool
	command []string
}

func newFaulty(t *testing.T) (*Agent, *faulty) {
	t.Helper()
	f := &faulty{Dry: &Dry{Root: t.TempDir()}, files: map[string]bool{}}
	a := New(f, "test")
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	if err := a.Boot(); err != nil {
		t.Fatal(err)
	}
	return a, f
}

func (f *faulty) failWrite(path string, on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[path] = on
}

func (f *faulty) failCommand(prefix ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.command = prefix
}

func (f *faulty) WriteFile(path string, data []byte, mode os.FileMode) error {
	f.mu.Lock()
	bad := f.files[path]
	f.mu.Unlock()
	if bad {
		return errors.New("no space left on device")
	}
	return f.Dry.WriteFile(path, data, mode)
}

func (f *faulty) Run(name string, args ...string) (string, error) {
	return f.RunStdin("", name, args...)
}

func (f *faulty) RunStdin(stdin, name string, args ...string) (string, error) {
	f.mu.Lock()
	cmd := f.command
	f.mu.Unlock()
	if len(cmd) > 0 && strings.HasPrefix(strings.Join(append([]string{name}, args...), " "), strings.Join(cmd, " ")) {
		return "", errors.New("exit status 2")
	}
	return f.Dry.RunStdin(stdin, name, args...)
}

func hasEvent(a *Agent, level Level, text string) bool {
	for _, e := range a.events.List(200) {
		if e.Level == level && strings.Contains(e.Text, text) {
			return true
		}
	}
	return false
}

func withQoS(c *config.Config) *config.Config {
	c = c.Clone()
	c.WANs[0].QoS = config.QoS{Enabled: true, DownloadMbps: 500, UploadMbps: 50}
	return c
}

// Shaping that was asked for and could not be set up fails the apply,
// which is then reverted, like a firewall or interface that fails.
func TestQoSFailureFailsApply(t *testing.T) {
	a, f := newFaulty(t)
	f.failCommand("tc", "qdisc", "replace")
	if err := a.SetCandidate(withQoS(a.State().Running)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err == nil {
		t.Fatal("apply reported success although the shaper did not load")
	}
	st := a.State()
	if st.Running.WANs[0].QoS.Enabled {
		t.Error("running settings claim QoS is on")
	}
	if !st.Candidate.WANs[0].QoS.Enabled {
		t.Error("the change should stay in the candidate to fix or retry")
	}
	if len(a.History()) != 1 {
		t.Error("a failed change entered the history")
	}
}

// Re-applying a shaper that did not change (another setting changed) does
// not undo that other change, but it is reported.
func TestQoSFailureOnUnchangedShaperIsReported(t *testing.T) {
	a, f := newFaulty(t)
	if err := a.SetCandidate(withQoS(a.State().Running)); err != nil {
		t.Fatal(err)
	}
	if res, err := a.Apply(); err != nil {
		t.Fatal(err)
	} else if res.Confirm != nil {
		if err := a.Confirm(); err != nil {
			t.Fatal(err)
		}
	}
	f.failCommand("tc", "qdisc", "replace")
	c := a.State().Running.Clone()
	c.DNS.Upstream, c.DNS.Servers = "custom", []string{"9.9.9.9"}
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err != nil {
		t.Fatalf("an unrelated change failed: %v", err)
	}
	if !hasEvent(a, LevelWarn, "Traffic shaping could not be set up") {
		t.Error("the failed shaper was not reported")
	}
}

// If the new settings cannot be saved, a restart would bring the old ones
// back: the router goes back to them right away instead.
func TestSaveFailureRevertsTheChange(t *testing.T) {
	a, f := newFaulty(t)
	old := a.State().Running.DNS.Servers
	c := a.State().Running.Clone()
	c.DNS.Upstream, c.DNS.Servers = "custom", []string{"9.9.9.9"}
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	f.failWrite(RunningPath, true)
	if _, err := a.Apply(); err == nil {
		t.Fatal("apply reported success although the settings were not saved")
	}
	if got := a.State().Running.DNS.Servers; strings.Join(got, ",") != strings.Join(old, ",") {
		t.Errorf("running settings = %v, want the saved %v", got, old)
	}
	b, _ := f.ReadFile("/run/gatenova/dnsnova.toml")
	if strings.Contains(string(b), "9.9.9.9") {
		t.Error("dnsnova still runs the unsaved change")
	}
	dm, _ := f.ReadFile("/run/gatenova/dnsmasq.conf")
	if strings.Contains(string(dm), "server=9.9.9.9") {
		t.Error("dnsmasq still runs the unsaved change")
	}
	if a.State().Degraded != nil {
		t.Error("a clean revert is not degraded")
	}
}

// The history is a record of the change, not part of it.
func TestHistoryFailureIsNotAnApplyFailure(t *testing.T) {
	a, f := newFaulty(t)
	c := a.State().Running.Clone()
	c.DNS.Upstream, c.DNS.Servers = "custom", []string{"9.9.9.9"}
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	f.failWrite(HistoryIndex, true)
	if _, err := a.Apply(); err != nil {
		t.Fatalf("apply failed because of the history: %v", err)
	}
	saved, err := a.store.loadConfig(RunningPath)
	if err != nil || saved.DNS.Servers[0] != "9.9.9.9" {
		t.Fatalf("the change was not saved: %v", err)
	}
	if !hasEvent(a, LevelWarn, "history entry could not be written") {
		t.Error("the missing history entry was not reported")
	}
}

func withBlockRule(c *config.Config) *config.Config {
	c = c.Clone()
	c.Firewall.Rules = append(c.Firewall.Rules, config.Rule{ID: "r9", Interface: "lan", Enabled: true,
		Action: config.ActBlock, Source: "any", Destination: "any", Description: "block all"})
	return c
}

// A confirmed change that cannot be saved is rolled back like one that
// was not confirmed; it stays in the candidate.
func TestConfirmSaveFailureRollsBack(t *testing.T) {
	a, f := newFaulty(t)
	n := len(a.State().Running.Firewall.Rules)
	if err := a.SetCandidate(withBlockRule(a.State().Running)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	f.failWrite(RunningPath, true)
	if err := a.Confirm(); err == nil {
		t.Fatal("confirm reported success although the settings were not saved")
	}
	st := a.State()
	if len(st.Running.Firewall.Rules) != n {
		t.Error("the unsaved change is still running")
	}
	if len(st.Candidate.Firewall.Rules) != n+1 {
		t.Error("the change should stay in the candidate")
	}
	if st.Confirm != nil {
		t.Error("still waiting for confirmation")
	}
}

// A rollback that fails leaves the router in a state that says so, until
// the saved settings are loaded again.
func TestFailedRollbackIsDegradedUntilReapplied(t *testing.T) {
	a, f := newFaulty(t)
	if err := a.SetCandidate(withBlockRule(a.State().Running)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	f.failCommand("nft", "-f")
	if err := a.Revert(); err == nil {
		t.Fatal("revert reported success although the firewall did not load")
	}
	st := a.State()
	if st.Degraded == nil {
		t.Fatal("no degraded state after a failed rollback")
	}
	saved, _ := a.store.loadConfig(RunningPath)
	if len(st.Running.Firewall.Rules) != len(saved.Firewall.Rules) {
		t.Error("running should name the saved settings (what a restart loads)")
	}
	if a.Status().Health.Level != HealthCritical {
		t.Error("the health summary does not show the degraded state")
	}
	f.failCommand()
	if err := a.Reapply("admin"); err != nil {
		t.Fatal(err)
	}
	if a.State().Degraded != nil {
		t.Error("still degraded after the saved settings loaded")
	}
}

// The countdown shows the real window: three minutes when a LAN address
// changes, whatever the setting says.
func TestConfirmWindowReported(t *testing.T) {
	a, _ := newFaulty(t)
	c := a.State().Running.Clone()
	c.LANs[0].Address = "192.168.1.2/24" // same subnet, new router address
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if got := a.State().ConfirmSeconds; got != 180 {
		t.Errorf("confirm_seconds before applying = %d, want 180", got)
	}
	res, err := a.Apply()
	if err != nil {
		t.Fatal(err)
	}
	if res.Confirm == nil || res.Confirm.Seconds != 180 {
		t.Fatalf("confirm window = %+v, want 180 seconds", res.Confirm)
	}
	if a.Status().Confirm.Seconds != 180 {
		t.Error("status reports another window")
	}
}

// A draft that cannot be saved is not the draft: what the interface shows
// is what a restart brings back.
func TestDraftSaveFailureKeepsTheOldDraft(t *testing.T) {
	for _, discard := range []bool{false, true} {
		a, f := newFaulty(t)
		c := a.State().Running.Clone()
		c.System.Hostname = "draft"
		if discard {
			if err := a.SetCandidate(c); err != nil {
				t.Fatal(err)
			}
		}
		f.failWrite(CandidatePath, true)
		var err error
		if discard {
			err = a.Discard()
		} else {
			err = a.SetCandidate(c)
		}
		if err == nil {
			t.Fatal("reported success although nothing was saved")
		}
		b := New(f, "restart")
		if err := b.Load(); err != nil {
			t.Fatal(err)
		}
		if now, then := a.State().Candidate.System.Hostname, b.State().Candidate.System.Hostname; now != then {
			t.Errorf("discard=%v: the draft is %q now and %q after a restart", discard, now, then)
		}
	}
}

// When a change fails and going back fails too, the answer must not read
// as if the router were back on the old settings.
func TestFailedRollbackIsNotReportedAsReverted(t *testing.T) {
	dns := func(a *Agent) *config.Config {
		c := a.State().Running.Clone()
		c.DNS.Upstream, c.DNS.Servers = "custom", []string{"9.9.9.9"}
		return c
	}
	for name, run := range map[string]func(*testing.T, *Agent, *faulty) error{
		"apply": func(t *testing.T, a *Agent, f *faulty) error {
			if err := a.SetCandidate(withBlockRule(a.State().Running)); err != nil {
				t.Fatal(err)
			}
			f.failCommand("nft", "-f")
			_, err := a.Apply()
			return err
		},
		"save": func(t *testing.T, a *Agent, f *faulty) error {
			if err := a.SetCandidate(dns(a)); err != nil {
				t.Fatal(err)
			}
			f.failWrite(RunningPath, true)
			f.failCommand("nft", "-f") // the DNS change does not load it, going back does
			_, err := a.Apply()
			return err
		},
		"confirm": func(t *testing.T, a *Agent, f *faulty) error {
			if err := a.SetCandidate(withBlockRule(a.State().Running)); err != nil {
				t.Fatal(err)
			}
			if _, err := a.Apply(); err != nil {
				t.Fatal(err)
			}
			f.failWrite(RunningPath, true)
			f.failCommand("nft", "-f")
			return a.Confirm()
		},
		"ha sync": func(t *testing.T, a *Agent, f *faulty) error {
			lan := a.running.LANs[0].ID
			a.running.HA = config.HA{Enabled: true, Role: config.HARoleStandby, SyncInterface: lan,
				PeerAddress: "192.168.1.2", SharedSecret: "0123456789abcdef0123456789abcdef",
				VirtualIPs: []config.HAVirtualIP{{Interface: lan, Address: "192.168.1.254/24"}}}
			a.running.Normalize()
			f.failWrite(RunningPath, true)
			f.failCommand("nft", "-f")
			return a.applyHASyncedConfig(haEnvelope{NodeName: "primary", Config: dns(a)})
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, f := newFaulty(t)
			err := run(t, a, f)
			if err == nil {
				t.Fatal("reported success")
			}
			if a.State().Degraded == nil {
				t.Fatal("not degraded")
			}
			if !strings.Contains(err.Error(), "Going back to the saved settings did not complete") {
				t.Errorf("the answer does not say that going back failed: %v", err)
			}
			for _, e := range a.events.List(200) {
				if strings.Contains(e.Text, "reverted") || strings.Contains(e.Text, "rolled back") {
					t.Errorf("event claims a rollback: %s", e.Text)
				}
			}
			if strings.Contains(err.Error(), "reverted") || strings.Contains(err.Error(), "rolled back") {
				t.Errorf("the answer claims a rollback: %v", err)
			}
		})
	}
}
