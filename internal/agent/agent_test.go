package agent

import (
	"fmt"
	"strings"
	"testing"

	"gatenova/internal/config"
)

func newDry(t *testing.T) (*Agent, *Dry) {
	t.Helper()
	d := &Dry{Root: t.TempDir()}
	a := New(d, "test")
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	if err := a.Boot(); err != nil {
		t.Fatal(err)
	}
	return a, d
}

func TestApplyWithoutConfirm(t *testing.T) {
	a, d := newDry(t)
	c := a.State().Candidate.Clone()
	c.DNS.Upstream, c.DNS.Servers = "custom", []string{"9.9.9.9"}
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	res, err := a.Apply()
	if err != nil {
		t.Fatal(err)
	}
	if res.Confirm != nil {
		t.Fatal("DNS change should not need confirmation")
	}
	if strings.Join(res.Reloaded, ",") != "dhcp/dns" {
		t.Errorf("only DNS should reload, got %v", res.Reloaded)
	}
	if got := a.State().Running.DNS.Servers[0]; got != "9.9.9.9" {
		t.Errorf("running not updated: %s", got)
	}
	if n := len(a.History()); n != 2 {
		t.Errorf("history entries = %d, want 2", n)
	}
	b, _ := d.ReadFile("/run/gatenova/dnsmasq.conf")
	if !strings.Contains(string(b), "server=9.9.9.9") {
		t.Error("dnsmasq.conf not rewritten")
	}
	if _, err := a.Apply(); err != ErrNoChanges {
		t.Errorf("second apply: %v", err)
	}
}

func TestConfirmAndRollback(t *testing.T) {
	a, _ := newDry(t)
	orig := a.State().Running.Clone()
	c := orig.Clone()
	c.Firewall.Rules = append(c.Firewall.Rules, config.Rule{ID: "r2", Interface: "lan", Enabled: true, Action: config.ActBlock, Source: "any", Destination: "any", Description: "block all"})
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	res, err := a.Apply()
	if err != nil {
		t.Fatal(err)
	}
	if res.Confirm == nil {
		t.Fatal("rule change should need confirmation")
	}
	if _, err := a.Apply(); err != ErrConfirmPending {
		t.Errorf("apply while pending: %v", err)
	}
	// A stale timer from an earlier change must not revert this one.
	a.confirmTimeout(&pendingConfirm{})
	if a.State().Confirm == nil {
		t.Fatal("stale timer reverted a newer pending change")
	}
	// Simulate this change's timer firing.
	a.confirmTimeout(a.pending)
	st := a.State()
	if len(st.Running.Firewall.Rules) != len(orig.Firewall.Rules) {
		t.Error("rollback did not restore running config")
	}
	if len(st.Candidate.Firewall.Rules) != len(orig.Firewall.Rules)+1 {
		t.Error("rejected change should stay in the candidate")
	}
	if n := len(a.History()); n != 1 {
		t.Errorf("rolled-back change must not enter history, got %d entries", n)
	}
	// Apply again and confirm this time.
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	if err := a.Confirm(); err != nil {
		t.Fatal(err)
	}
	if n := len(a.History()); n != 2 {
		t.Errorf("history entries = %d, want 2", n)
	}
	if len(a.State().Changes) != 0 {
		t.Error("candidate should match running after confirm")
	}
}

func TestRejectsInvalidCandidate(t *testing.T) {
	a, _ := newDry(t)
	c := a.State().Candidate.Clone()
	c.LANs[0].Address = "not-an-ip"
	if err := a.SetCandidate(c); err == nil {
		t.Fatal("invalid candidate accepted")
	}
}

func TestRestoreFromHistory(t *testing.T) {
	a, _ := newDry(t)
	c := a.State().Candidate.Clone()
	c.System.Hostname = "edge"
	_ = a.SetCandidate(c)
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	_ = a.Confirm()
	if err := a.Restore(1); err != nil {
		t.Fatal(err)
	}
	if a.State().Candidate.System.Hostname != "gatenova" {
		t.Error("restore did not load the old snapshot into the candidate")
	}
}

func TestExposureSummaryWording(t *testing.T) {
	for n, want := range map[int]string{
		0: "Nothing behind this router is reachable from the internet.",
		1: "1 service or port is reachable from the internet.",
		3: "3 services or ports are reachable from the internet.",
	} {
		if got := exposureSummary(n); got != want {
			t.Errorf("exposureSummary(%d) = %q, want %q", n, got, want)
		}
	}
}

// Config history and events say who applied a change.
func TestApplyRecordsWho(t *testing.T) {
	a, _ := newDry(t)
	c := a.State().Candidate.Clone()
	c.DNS.Upstream, c.DNS.Servers = "custom", []string{"9.9.9.9"}
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ApplyAs("alex"); err != nil {
		t.Fatal(err)
	}
	if h := a.History(); len(h) == 0 || h[0].User != "alex" {
		t.Errorf("history = %+v", h)
	}
	if ev := a.events.List(5); !strings.Contains(ev[0].Text, "by alex") {
		t.Errorf("event = %q", ev[0].Text)
	}
}

// nftFails is a dry system on which loading the generated ruleset fails,
// like an nft that cannot parse it.
type nftFails struct{ *Dry }

func (n nftFails) Run(name string, args ...string) (string, error) {
	if name == "nft" && len(args) == 2 && args[0] == "-f" {
		n.Dry.Run(name, args...)
		return "", fmt.Errorf("exit status 1: Could not resolve protocol name")
	}
	return n.Dry.Run(name, args...)
}

func TestBootFailureFallsBackToLockdown(t *testing.T) {
	d := &Dry{Root: t.TempDir()}
	a := New(nftFails{d}, "test")
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	if err := a.Boot(); err == nil {
		t.Fatal("Boot should report the failed ruleset")
	}
	if !strings.Contains(strings.Join(d.Log, "\n"), "nft -f -") {
		t.Fatal("lockdown ruleset not loaded")
	}
	// The LAN must still get DHCP/DNS so a browser can reach the web UI.
	if a.applied == nil || len(a.applied.Components["dnsmasq"]) == 0 {
		t.Fatal("services would not start after a failed ruleset")
	}
	// The firewall stays marked unapplied so the next apply loads it.
	if _, ok := a.applied.Components["nft"]; ok {
		t.Fatal("failed ruleset recorded as applied")
	}
	found := false
	for _, e := range a.events.List(100) {
		if e.Level == LevelError && strings.Contains(e.Text, "lockdown") {
			found = true
		}
	}
	if !found {
		t.Error("no error event about the lockdown")
	}
}

// Starting the agent reloads the UPnP table, which empties it; miniupnpd
// must be restarted to put its mappings (kept in its lease file) back.
func TestAgentRestartRestoresUPnPMappings(t *testing.T) {
	a, d := newDry(t)
	c := a.State().Candidate.Clone()
	c.UPnP.Enabled, c.UPnP.WAN, c.UPnP.LANs = true, c.WANs[0].ID, []string{c.LANs[0].ID}
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	// A new agent process on the same system, as after a crash or update.
	b := New(d, "test")
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	if err := b.Boot(); err != nil {
		t.Fatal(err)
	}
	d.Log = nil
	b.startServices(b.applied)
	log := strings.Join(d.Log, "\n")
	load := strings.Index(log, "nft -f /run/gatenova/upnp.nft")
	restart := strings.Index(log, "systemctl restart gatenova-upnp.service")
	if load < 0 || restart < load {
		t.Fatalf("miniupnpd not restarted after its table was reloaded:\n%s", log)
	}
}

// A machine without any network port (or one whose driver is missing)
// still gets valid factory settings, so the router starts and its console
// can assign ports later.
func TestFirstBootWithoutPorts(t *testing.T) {
	detect := func(n []NIC) string { return DetectWAN(n) }
	c := config.Default(firstBootOrder(nil, detect))
	if err := c.Validate(); err != nil {
		t.Fatalf("factory settings without ports are invalid: %v", err)
	}
	got := firstBootOrder([]NIC{{Name: "enp1s0"}, {Name: "enp2s0"}, {Name: "enp3s0"}}, func([]NIC) string { return "enp2s0" })
	if strings.Join(got, ",") != "enp2s0,enp1s0,enp3s0" {
		t.Errorf("order = %v, want the WAN first", got)
	}
}
