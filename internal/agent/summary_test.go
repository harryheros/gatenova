package agent

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func line(name, state string) WANStatus { return WANStatus{Name: name, Enabled: true, State: state} }

// The summary looks at more than the internet lines, and its overall level
// is the worst of its checks.
func TestHealthSummary(t *testing.T) {
	up := []WANStatus{line("Fiber", "up")}
	cases := []struct {
		name  string
		in    healthInputs
		level HealthLevel
		check string // a check that must be present, with that level
	}{
		{"all good", healthInputs{WANs: up, Mem: [2]uint64{800 << 20, 1 << 30}, Conntrack: [2]uint64{10, 1000}}, HealthOK, "internet"},
		{"no line enabled", healthInputs{}, HealthCritical, "internet"},
		{"before the first probe", healthInputs{WANs: []WANStatus{line("Fiber", "connecting")}}, HealthWarning, "internet"},
		{"offline", healthInputs{WANs: []WANStatus{line("Fiber", "down")}}, HealthCritical, "internet"},
		{"one of two down", healthInputs{WANs: []WANStatus{line("Fiber", "up"), line("LTE", "down")}}, HealthWarning, "internet"},
		{"degraded settings", healthInputs{WANs: up, Degraded: &Degraded{Reason: "x"}}, HealthCritical, "settings"},
		{"dns down", healthInputs{WANs: up, DNS: &EncryptedInfo{State: "down"}}, HealthCritical, "dns"},
		{"dns fallback", healthInputs{WANs: up, DNS: &EncryptedInfo{State: "fallback"}}, HealthWarning, "dns"},
		{"core service failed", healthInputs{WANs: up, FailedUnits: []string{"gatenova-dnsmasq.service"}}, HealthCritical, "services"},
		{"other service failed", healthInputs{WANs: up, FailedUnits: []string{"irqbalance.service"}}, HealthWarning, "services"},
		{"conntrack 80%", healthInputs{WANs: up, Conntrack: [2]uint64{800, 1000}}, HealthWarning, "connections"},
		{"conntrack 95%", healthInputs{WANs: up, Conntrack: [2]uint64{950, 1000}}, HealthCritical, "connections"},
		{"memory 8%", healthInputs{WANs: up, Mem: [2]uint64{80, 1000}}, HealthWarning, "memory"},
		{"memory 3%", healthInputs{WANs: up, Mem: [2]uint64{30, 1000}}, HealthCritical, "memory"},
		{"settings in RAM", healthInputs{WANs: up, Storage: &storageInfo{InMemory: true}}, HealthCritical, "storage"},
		{"running from the disc", healthInputs{WANs: up, Storage: &storageInfo{InMemory: true, Live: true}}, HealthWarning, "storage"},
		{"settings partition full", healthInputs{WANs: up, Storage: &storageInfo{Free: 8 << 20, Total: 6 << 30}}, HealthCritical, "storage"},
		{"settings partition 10% free", healthInputs{WANs: up, Storage: &storageInfo{Free: 600 << 20, Total: 6 << 30}}, HealthWarning, "storage"},
		{"hot, with a trip point", healthInputs{WANs: up, TempC: 92, TempMax: 105}, HealthWarning, "temperature"},
		{"too hot", healthInputs{WANs: up, TempC: 97}, HealthCritical, "temperature"},
	}
	for _, c := range cases {
		s := summarize(c.in)
		if s.Level != c.level {
			t.Errorf("%s: level %s, want %s (%+v)", c.name, s.Level, c.level, s.Checks)
		}
		found := false
		for _, ch := range s.Checks {
			if ch.ID == c.check && (ch.Level == c.level || c.level == HealthOK) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no %s check at %s: %+v", c.name, c.check, c.level, s.Checks)
		}
	}
}

func TestParseFailedUnitsFiltersHousekeeping(t *testing.T) {
	out := strings.Join([]string{
		"dpkg-db-backup.service         loaded failed failed Daily dpkg database backup service",
		"e2scrub_all.service            loaded failed failed Online ext4 Metadata Check for All Filesystems",
		"fstrim.service                 loaded failed failed Discard unused filesystem blocks",
		"systemd-tmpfiles-clean.service loaded failed failed Cleanup of Temporary Directories",
		"qemu-guest-agent.service       loaded failed failed QEMU Guest Agent",
		"systemd-networkd-wait-online.service loaded failed failed Wait for Network",
		"irqbalance.service             loaded failed failed irqbalance daemon",
		"gatenova-dnsmasq.service       loaded failed failed GateNova DHCP and DNS",
		"systemd-resolved.service       loaded failed failed Network Name Resolution",
	}, "\n")
	got := parseFailedUnits(out)
	want := []string{"irqbalance.service", "gatenova-dnsmasq.service", "systemd-resolved.service"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseFailedUnits = %v, want %v", got, want)
	}
}

type stubFailedSys struct {
	Dry
	out      string
	resetCnt int
}

func (s *stubFailedSys) DryRun() bool { return false }
func (s *stubFailedSys) Run(name string, args ...string) (string, error) {
	if name == "systemctl" && len(args) > 0 && args[0] == "list-units" {
		return s.out, nil
	}
	if name == "systemctl" && len(args) > 0 && args[0] == "reset-failed" {
		s.resetCnt++
		s.out = ""
		return "", nil
	}
	return "", nil
}

func TestFailedUnitsEventsAndReset(t *testing.T) {
	sys := &stubFailedSys{
		Dry: Dry{Root: t.TempDir()},
		out: "dpkg-db-backup.service loaded failed failed backup\nirqbalance.service loaded failed failed irqbalance\n",
	}
	ev := NewEvents()
	a := &Agent{sys: sys, events: ev}

	if got := a.failed.get(sys, ev); !slices.Equal(got, []string{"irqbalance.service"}) {
		t.Fatalf("first poll = %v, want [irqbalance.service]", got)
	}
	list := ev.List(10)
	if len(list) != 1 || list[0].Level != LevelWarn || !strings.Contains(list[0].Text, "irqbalance.service") {
		t.Fatalf("expected one warn event for irqbalance.service, got %+v", list)
	}

	// Expire cache and poll again with the same failure: no duplicate event.
	a.failed.at = time.Now().Add(-time.Minute)
	_ = a.failed.get(sys, ev)
	if len(ev.List(10)) != 1 {
		t.Fatalf("duplicate event recorded: %+v", ev.List(10))
	}

	// Clearing resets systemd failed units and invalidates the cache.
	if err := a.ResetFailed("admin"); err != nil {
		t.Fatal(err)
	}
	if sys.resetCnt != 1 {
		t.Fatalf("systemctl reset-failed calls = %d, want 1", sys.resetCnt)
	}
	if got := a.failed.get(sys, ev); len(got) != 0 {
		t.Fatalf("after reset, failed units = %v, want empty", got)
	}
	// Recovering naturally logs a recovery event.
	sys.out = "gatenova-dnsmasq.service loaded failed failed dnsmasq\n"
	a.failed.at = time.Now().Add(-time.Minute)
	_ = a.failed.get(sys, ev)
	sys.out = ""
	a.failed.at = time.Now().Add(-time.Minute)
	_ = a.failed.get(sys, ev)
	all := ev.List(10)
	if all[0].Level != LevelSuccess || !strings.Contains(all[0].Text, "Service recovered: gatenova-dnsmasq.service") {
		t.Fatalf("expected recovery event, got %+v", all[0])
	}
	if all[1].Level != LevelError || !strings.Contains(all[1].Text, "Service stopped: gatenova-dnsmasq.service") {
		t.Fatalf("expected error event for core unit, got %+v", all[1])
	}
}

// Memory and disk space are binary sizes and say so (MiB, GiB).
func TestSizesInBinaryUnits(t *testing.T) {
	for b, want := range map[uint64]string{
		512 << 20:  "512 MiB",
		1536 << 20: "1.5 GiB",
		12 << 30:   "12 GiB",
	} {
		if got := mib(b); got != want {
			t.Errorf("mib(%d) = %q, want %q", b, got, want)
		}
	}
}
