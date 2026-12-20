package agent

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

// wanSys records the commands a WAN action runs.
type wanSys struct {
	*Dry
	mu   sync.Mutex
	cmds []string
}

func (*wanSys) DryRun() bool { return false }
func (s *wanSys) Run(name string, args ...string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cmds = append(s.cmds, name+" "+strings.Join(args, " "))
	if name == "conntrack" {
		return "2 flow entries have been deleted.", nil
	}
	return "", nil
}
func (s *wanSys) RunStdin(string, string, ...string) (string, error) { return "", nil }
func (s *wanSys) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cmds
	s.cmds = nil
	return c
}

func wanAgent(t *testing.T) (*Agent, *wanSys) {
	t.Helper()
	sys := &wanSys{Dry: &Dry{Root: t.TempDir()}}
	a := New(sys, "test")
	cfg := config.Default([]string{"eth0", "eth1", "eth2"})
	cfg.WANs = append(cfg.WANs, config.WAN{ID: "wan2", Name: "Cable", Device: "eth2", Type: config.WANPPPoE, Enabled: true,
		PPPoE: &config.PPPoE{Username: "u", Password: "p"}, Priority: 2, Weight: 1, Monitor: []string{"192.0.2.1"}})
	cfg.LANs[0].Devices = []string{"eth1"}
	a.running = cfg
	out := &gen.Output{}
	for i, w := range cfg.WANs {
		out.WANs = append(out.WANs, gen.WANPlan{ID: w.ID, Index: i + 1, Mark: uint32(i + 1), Table: 101 + i, IfName: w.IfName(), Type: w.Type, Priority: w.Priority, Enabled: true})
	}
	a.health.Reconfigure(cfg, out)
	return a, sys
}

func stateOf(a *Agent, id string) WANStatus {
	for _, w := range a.health.Status(nil) {
		if w.ID == id {
			return w
		}
	}
	return WANStatus{}
}

// Disconnect takes the line down by hand: its traffic moves away at once
// and its connections close; Connect brings it back.
func TestWANDisconnectConnect(t *testing.T) {
	a, sys := wanAgent(t)
	sys.take()
	if err := a.WANAction("wan2", "disconnect", "admin"); err != nil {
		t.Fatal(err)
	}
	want := []string{"systemctl stop gatenova-ppp@wan2.service", "conntrack -D -f ipv4 --mark 2/0xff", "conntrack -D -f ipv6 --mark 2/0xff"}
	if got := sys.take(); !slices.Equal(got, want) {
		t.Fatalf("commands %q, want %q", got, want)
	}
	if st := stateOf(a, "wan2"); st.State != "down" || !st.Disconnected {
		t.Fatalf("status %+v", st)
	}
	if healthy := a.health.HealthySet(); healthy["wan2"] || !healthy["wan1"] {
		t.Fatalf("healthy %v", healthy)
	}
	var said bool
	for _, e := range a.events.List(5) {
		said = said || e.Text == "Cable disconnected by admin; traffic moved to the remaining lines, 4 connection(s) closed"
	}
	if !said {
		t.Errorf("events %+v", a.events.List(5))
	}
	// Probes skip it and its time down is no outage.
	a.health.tick()
	if p := a.quality.History("wan2", false, time.Now(), time.UTC).Summary; p.Probes != 0 || p.DownSec != 0 {
		t.Errorf("a disconnected line counted in line quality: %+v", p)
	}
	if st := stateOf(a, "wan2"); st.State != "down" || !st.Disconnected {
		t.Fatalf("after a tick %+v", st)
	}
	// An apply that brings interfaces up keeps it down.
	sys.take()
	a.reassertDisconnected(a.running)
	if got := sys.take(); !slices.Equal(got, []string{"systemctl stop gatenova-ppp@wan2.service"}) {
		t.Fatalf("after apply %q", got)
	}
	// Disconnecting again does nothing.
	if err := a.WANAction("wan2", "disconnect", ""); err != nil || len(sys.take()) != 0 {
		t.Fatal("a second disconnect acted")
	}
	if err := a.WANAction("wan2", "connect", "admin"); err != nil {
		t.Fatal(err)
	}
	if got := sys.take(); !slices.Equal(got, []string{"systemctl start gatenova-ppp@wan2.service"}) {
		t.Fatalf("connect %q", got)
	}
	if st := stateOf(a, "wan2"); st.State != "connecting" || st.Disconnected {
		t.Fatalf("after connect %+v", st)
	}
	if len(a.health.Held()) != 0 {
		t.Fatal("still held")
	}
}

func TestWANReconnectAndErrors(t *testing.T) {
	a, sys := wanAgent(t)
	sys.take()
	if err := a.WANAction("wan1", "reconnect", ""); err != nil {
		t.Fatal(err)
	}
	if got := sys.take(); !slices.Equal(got, []string{"networkctl reconfigure eth0"}) {
		t.Fatalf("DHCP reconnect %q", got)
	}
	if err := a.WANAction("wan2", "reconnect", ""); err != nil {
		t.Fatal(err)
	}
	if got := sys.take(); len(got) != 3 || got[0] != "systemctl restart gatenova-ppp@wan2.service" {
		t.Fatalf("PPPoE reconnect %q", got)
	}
	// A DHCP line goes down and up as an interface.
	if err := a.WANAction("wan1", "disconnect", ""); err != nil {
		t.Fatal(err)
	}
	// GateNova's own traffic moves to WAN 2 before the line goes down (new
	// connections from the LAN too: the WAN choice map, written the same way).
	got := sys.take()
	down, moved := slices.Index(got, "networkctl down eth0"), slices.Index(got, "ip -4 rule add priority 40000 lookup 102")
	if down < 0 || moved < 0 || moved > down {
		t.Fatalf("DHCP disconnect %q", got)
	}
	if err := a.WANAction("wan1", "reconnect", ""); err != nil { // disconnected: reconnect connects
		t.Fatal(err)
	}
	if got := sys.take(); !slices.Equal(got, []string{"networkctl up eth0"}) {
		t.Fatalf("reconnect of a disconnected line %q", got)
	}
	a.running.WANs[0].Type, a.running.WANs[0].Static = config.WANStatic, &config.Static{Address: "203.0.113.2/24", Gateway: "203.0.113.1"}
	if err := a.WANAction("wan1", "reconnect", ""); err == nil || !strings.Contains(err.Error(), "nothing to renew") {
		t.Errorf("static reconnect: %v", err)
	}
	if err := a.WANAction("wan9", "disconnect", ""); err == nil {
		t.Error("unknown WAN accepted")
	}
	if err := a.WANAction("wan1", "unplug", ""); err == nil {
		t.Error("unknown action accepted")
	}
	a.running.WANs[1].Enabled = false
	if err := a.WANAction("wan2", "disconnect", ""); err == nil || !strings.Contains(err.Error(), "switched off") {
		t.Errorf("disabled WAN: %v", err)
	}
}
