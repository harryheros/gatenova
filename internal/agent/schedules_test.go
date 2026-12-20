package agent

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gatenova/internal/config"
)

// schedSys is a live system whose conntrack holds a few connections; it
// records the nft transactions and the connections closed.
type schedSys struct {
	*Dry
	mu      sync.Mutex
	nft     []string
	deleted []string
	fail    bool
}

const ctV4 = `ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.60 dst=198.51.100.10 sport=50000 dport=443 src=198.51.100.10 dst=203.0.113.2 sport=443 dport=50000 [ASSURED] mark=1 use=1
ipv4     2 udp      17 20 src=192.168.1.61 dst=198.51.100.10 sport=5353 dport=53 src=198.51.100.10 dst=203.0.113.2 sport=53 dport=5353 mark=1 use=1
ipv4     2 tcp      6 300 ESTABLISHED src=192.168.1.60 dst=192.168.1.1 sport=51000 dport=443 src=192.168.1.1 dst=192.168.1.60 sport=443 dport=51000 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 300 ESTABLISHED src=192.168.1.70 dst=198.51.100.10 sport=40000 dport=80 src=198.51.100.10 dst=203.0.113.2 sport=80 dport=40000 [ASSURED] mark=1 use=1
ipv4     2 gre      47 100 src=192.168.1.60 dst=198.51.100.20 srckey=0x0 dstkey=0x0 src=198.51.100.20 dst=203.0.113.2 mark=1 use=1
`
const ctV6 = `ipv6     10 tcp      6 431999 ESTABLISHED src=2001:db8:ff::5 dst=2001:db8:1::10 sport=60000 dport=22 src=2001:db8:1::10 dst=2001:db8:ff::5 sport=22 dport=60000 [ASSURED] mark=1 use=1
`

func (*schedSys) DryRun() bool { return false }
func (s *schedSys) Run(name string, args ...string) (string, error) {
	if name != "conntrack" {
		return "", nil
	}
	switch {
	case slices.Contains(args, "-L") && slices.Contains(args, "ipv4"):
		return ctV4, nil
	case slices.Contains(args, "-L"):
		return ctV6, nil
	case slices.Contains(args, "-D"):
		s.mu.Lock()
		s.deleted = append(s.deleted, strings.Join(args, " "))
		s.mu.Unlock()
		return "conntrack v1.4.8 (conntrack-tools): 1 flow entries have been deleted.", nil
	}
	return "", nil
}
func (s *schedSys) RunStdin(stdin, name string, args ...string) (string, error) {
	if name == "nft" {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.fail {
			return "", errFake
		}
		s.nft = append(s.nft, stdin)
	}
	return "", nil
}

type fakeErr struct{}

func (fakeErr) Error() string { return "nft failed" }

var errFake = fakeErr{}

func (s *schedSys) take() (nft, deleted []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nft, deleted = s.nft, s.deleted
	s.nft, s.deleted = nil, nil
	return nft, deleted
}

func scheduledConfig() *config.Config {
	c := config.Default([]string{"eth0", "eth1"})
	c.System.Timezone = "UTC"
	c.Firewall.Rules = []config.Rule{
		{ID: "night", Interface: "lan", Enabled: true, Action: config.ActBlock, Family: "any", Protocol: "tcp", Source: "192.168.1.60", Destination: "any",
			Description: "Tablet off at night", Schedule: &config.Schedule{Start: "21:30", End: "07:00"}},
		{ID: "kid-day", Interface: "lan", Enabled: true, Action: config.ActPass, Family: "any", Protocol: "any", Source: "192.168.1.70", Destination: "any",
			Schedule: &config.Schedule{Start: "07:00", End: "21:30"}},
		{ID: "ssh-day", Interface: c.WANs[0].ID, Enabled: true, Action: config.ActPass, Family: "ipv6", Protocol: "tcp", Source: "any", Destination: "2001:db8:1::10",
			DestPort: "22", Schedule: &config.Schedule{Start: "09:00", End: "17:00"}},
	}
	return c
}

// At each boundary the sets change, and only the connections the rule
// that changed now decides against are closed.
func TestSchedulesToggleAndClose(t *testing.T) {
	sys := &schedSys{Dry: &Dry{Root: t.TempDir()}}
	a := New(sys, "test")
	cfg := scheduledConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	mon := func(hm string) time.Time {
		h, _ := time.Parse("15:04", hm)
		return time.Date(2026, 3, 2, h.Hour(), h.Minute(), 0, 0, time.UTC)
	}
	wan, lan := cfg.WANs[0].IfName(), cfg.LANs[0].IfName()

	// A fresh ruleset: every set is filled as the time says, nothing closed.
	a.schedulesAppliedAt(cfg, true, mon("12:00"))
	nft, del := sys.take()
	want := "flush set inet gatenova sched_0\nflush set inet gatenova sched_1\nadd element inet gatenova sched_1 { \"" + lan + "\" }\n" +
		"flush set inet gatenova sched_2\nadd element inet gatenova sched_2 { \"" + wan + "\" }\n"
	if len(nft) != 1 || nft[0] != want || len(del) != 0 {
		t.Fatalf("after load: nft %q, closed %q", nft, del)
	}
	if on := a.ScheduledRules(); on["night"] || !on["kid-day"] || !on["ssh-day"] {
		t.Fatalf("states %v", on)
	}
	// Nothing changes within the minute: no transaction.
	a.syncSchedulesAt(mon("12:01"))
	if nft, _ := sys.take(); len(nft) != 0 {
		t.Fatalf("idle minute wrote %q", nft)
	}
	// 17:00: the WAN pass rule ends; the SSH session it let in is closed.
	a.syncSchedulesAt(mon("17:00"))
	nft, del = sys.take()
	if len(nft) != 1 || nft[0] != "flush set inet gatenova sched_2\n" {
		t.Fatalf("17:00 nft %q", nft)
	}
	if len(del) != 1 || !strings.Contains(del[0], "-f ipv6 -p tcp -s 2001:db8:ff::5 -d 2001:db8:1::10 --sport 60000 --dport 22") {
		t.Fatalf("17:00 closed %q", del)
	}
	// 21:30: the night block starts and the day pass ends. The tablet's
	// web connection is closed; its web interface session, its other
	// protocols, the other devices, and the trusted network's own policy
	// (which still allows .70) are left alone.
	a.syncSchedulesAt(mon("21:30"))
	nft, del = sys.take()
	if len(nft) != 1 || !strings.Contains(nft[0], "add element inet gatenova sched_0 { \""+lan+"\" }") || !strings.Contains(nft[0], "flush set inet gatenova sched_1\n") {
		t.Fatalf("21:30 nft %q", nft)
	}
	if len(del) != 1 || !strings.Contains(del[0], "-f ipv4 -p tcp -s 192.168.1.60 -d 198.51.100.10 --sport 50000 --dport 443") {
		t.Fatalf("21:30 closed %q", del)
	}
	var started bool
	for _, e := range a.events.List(20) {
		started = started || e.Text == "Tablet off at night started on schedule; closed 1 connection(s)"
	}
	if !started {
		t.Errorf("no event for the night rule: %+v", a.events.List(5))
	}
	// A reload empties the sets: they are filled again, nothing is closed.
	a.schedulesAppliedAt(cfg, true, mon("21:31"))
	if nft, del := sys.take(); len(nft) != 1 || !strings.Contains(nft[0], "sched_0 { \""+lan+"\" }") || len(del) != 0 {
		t.Fatalf("reload: nft %q, closed %q", nft, del)
	}
	// Only the times changed (no reload): the new times count at once.
	moved := scheduledConfig()
	moved.FindRule("night").Schedule.Start = "22:00"
	a.schedulesAppliedAt(moved, false, mon("21:32"))
	if nft, _ := sys.take(); len(nft) != 1 || nft[0] != "flush set inet gatenova sched_0\n" {
		t.Fatalf("moved times: nft %q", nft)
	}
	// If nft refuses, the state stays as the kernel has it and the next
	// minute tries again.
	sys.fail = true
	a.syncSchedulesAt(mon("22:00"))
	if a.ScheduledRules()["night"] {
		t.Fatal("state changed although nft failed")
	}
	sys.fail = false
	a.syncSchedulesAt(mon("22:01"))
	if !a.ScheduledRules()["night"] {
		t.Fatal("not retried")
	}
}

// A scheduled block for one address closes its connections when its time
// comes, not when it is saved outside that time.
func TestNewlyBlockedWaitsForSchedule(t *testing.T) {
	a, _ := newFaulty(t)
	prev := a.State().Running.Clone()
	next := prev.Clone()
	now := time.Now().In(scheduleLocation(next))
	start := now.Add(2 * time.Hour).Format("15:04")
	end := now.Add(3 * time.Hour).Format("15:04")
	next.Firewall.Rules = append([]config.Rule{{ID: "later", Interface: next.WANs[0].ID, Enabled: true, Action: config.ActBlock,
		Family: "ipv4", Protocol: "any", Source: "203.0.113.9", Destination: "any", Schedule: &config.Schedule{Start: start, End: end}}}, next.Firewall.Rules...)
	a.closeNewlyBlocked(prev, next)
	if closedEvents(a) != 0 {
		t.Fatal("a block rule outside its time closed connections")
	}
}

func TestParseCtFlow(t *testing.T) {
	f, ok := parseCtFlow(strings.Split(ctV4, "\n")[0])
	if !ok || f.proto != "tcp" || f.src.String() != "192.168.1.60" || f.dst.String() != "198.51.100.10" || f.sport != 50000 || f.dport != 443 || f.mark != 1 {
		t.Fatalf("%+v %v", f, ok)
	}
	if _, ok := parseCtFlow(strings.Split(ctV4, "\n")[4]); ok {
		t.Error("a GRE flow was read; rules cannot name it")
	}
	f, ok = parseCtFlow("ipv4     2 icmp     1 29 src=192.168.1.60 dst=1.1.1.1 type=8 code=0 id=7 src=1.1.1.1 dst=203.0.113.2 type=0 code=0 id=7 mark=1 use=1")
	if !ok || f.proto != "icmp" || f.dst.String() != "1.1.1.1" {
		t.Fatalf("icmp: %+v %v", f, ok)
	}
}
