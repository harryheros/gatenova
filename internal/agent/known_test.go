package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gatenova/internal/config"
)

type sentLog struct {
	mu   sync.Mutex
	msgs []message
}

func knownAgent(t *testing.T) (*Agent, *config.Config, *sentLog) {
	t.Helper()
	a := New(&liveSys{&Dry{Root: t.TempDir()}}, "test")
	a.known.path = filepath.Join(t.TempDir(), "known.json")
	cfg := config.Default([]string{"eth0", "eth1"})
	cfg.Notify.Events.NewDevice = true
	cfg.Notify.Webhooks = []config.Webhook{{ID: "w1", Name: "ntfy", Enabled: true, Format: "json", URL: "https://example.com/hook"}}
	a.running = cfg
	sent := &sentLog{}
	a.notify.deliver = func(_ config.Notify, _, _ string, m message) error {
		sent.mu.Lock()
		sent.msgs = append(sent.msgs, m)
		sent.mu.Unlock()
		return nil
	}
	return a, cfg, sent
}

func eventTexts(a *Agent) []string {
	var out []string
	for _, e := range a.events.List(50) {
		out = append(out, e.Text)
	}
	return out
}

func queuedTitles(a *Agent) []string {
	a.notify.mu.Lock()
	defer a.notify.mu.Unlock()
	var out []string
	for _, q := range a.notify.queue {
		out = append(out, q.m.Title+": "+q.m.Body)
	}
	return out
}

// "New" means never seen: what is there when GateNova starts remembering
// is remembered quietly, a lease that comes back is no news, and a phone's
// new private address under its known name is noted, not announced.
func TestNewDevices(t *testing.T) {
	a, cfg, sent := knownAgent(t)
	t0 := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	tv := Device{MAC: "3c:22:fb:13:4a:35", IP: "192.168.1.109", Hostname: "living-room-tv", Vendor: "LG", LAN: "lan"}
	phone := Device{MAC: "5a:11:22:33:44:55", IP: "192.168.1.120", Hostname: "Harrys-iPhone", Vendor: "", LAN: "lan"}
	a.checkNewDevices(cfg, []Device{tv, phone}, t0)
	// Still within the quiet start: also remembered without a word.
	late := Device{MAC: "3c:22:fb:13:4a:36", IP: "192.168.1.110", Hostname: "printer", LAN: "lan"}
	a.checkNewDevices(cfg, []Device{tv, phone, late}, t0.Add(5*time.Minute))
	if ev := eventTexts(a); len(ev) != 0 {
		t.Fatalf("quiet start announced %q", ev)
	}
	if a.FirstSeen(tv.MAC) != t0.Unix() || a.FirstSeen(late.MAC) != t0.Add(5*time.Minute).Unix() {
		t.Fatal("first seen not kept")
	}
	// After it: a new device is announced, once.
	cam := Device{MAC: "00:1f:54:aa:bb:cc", IP: "192.168.1.150", Vendor: "Lorex", LAN: "lan"}
	t1 := t0.Add(20 * time.Minute)
	a.checkNewDevices(cfg, []Device{tv, phone, cam}, t1)
	a.checkNewDevices(cfg, []Device{tv, phone, cam}, t1.Add(time.Minute))
	ev := eventTexts(a)
	if len(ev) != 1 || ev[0] != "New device on LAN: Lorex (00:1f:54:aa:bb:cc)" {
		t.Fatalf("events %q", ev)
	}
	// Notified through the webhook (queued, then delivered).
	want := "New device on LAN: Lorex (00:1f:54:aa:bb:cc) joined LAN as 192.168.1.150."
	for i := 0; ; i++ {
		sent.mu.Lock()
		var got []string
		for _, m := range sent.msgs {
			got = append(got, m.Title+": "+m.Body)
		}
		sent.mu.Unlock()
		if len(got) == 1 && got[0] == want {
			break
		}
		if i > 40 || len(got) > 1 {
			t.Fatalf("sent %q, queued %q", got, queuedTitles(a))
		}
		time.Sleep(25 * time.Millisecond)
	}
	// The phone again, with a new private address and its name.
	phone2 := phone
	phone2.MAC, phone2.IP = "ae:01:02:03:04:05", "192.168.1.121"
	stranger := Device{MAC: "be:01:02:03:04:05", IP: "192.168.1.122", LAN: "lan"}
	a.checkNewDevices(cfg, []Device{tv, phone2, stranger}, t1.Add(2*time.Minute))
	ev = eventTexts(a)
	if !strings.Contains(strings.Join(ev, "\n"), "Harrys-iPhone uses a new private address on LAN (ae:01:02:03:04:05)") {
		t.Errorf("events %q", ev)
	}
	if !strings.Contains(strings.Join(ev, "\n"), "New device on LAN: be:01:02:03:04:05 (be:01:02:03:04:05, a private address)") {
		t.Errorf("stranger not announced: %q", ev)
	}

	// Remembered on disk: a restart does not start quietly again.
	b, err := os.ReadFile(a.known.path)
	if err != nil || !strings.Contains(string(b), "00:1f:54:aa:bb:cc") {
		t.Fatalf("saved %s %v", b, err)
	}
	r, rcfg, _ := knownAgent(t)
	r.known.path = a.known.path
	newcomer := Device{MAC: "00:1f:54:aa:bb:cd", IP: "192.168.1.151", LAN: "lan"}
	r.checkNewDevices(rcfg, []Device{cam, newcomer}, t1.Add(time.Hour))
	if ev := eventTexts(r); len(ev) != 1 || !strings.Contains(ev[0], "00:1f:54:aa:bb:cd") {
		t.Fatalf("after restart %q", ev)
	}
}

func TestKnownDevicesBounded(t *testing.T) {
	a, cfg, _ := knownAgent(t)
	t0 := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	a.checkNewDevices(cfg, nil, t0) // starts remembering
	var devs []Device
	for i := 0; i < maxKnown+10; i++ {
		devs = append(devs, Device{MAC: macN(i), LAN: "lan"})
	}
	a.checkNewDevices(cfg, devs, t0)
	if n := len(a.known.list); n != maxKnown {
		t.Fatalf("%d remembered, want %d", n, maxKnown)
	}
}

func macN(i int) string {
	return fmt.Sprintf("02:00:00:%02x:%02x:%02x", byte(i>>16), byte(i>>8), byte(i))
}

// A line disconnected by hand is no outage to report.
func TestDisconnectedLineNotReported(t *testing.T) {
	n := newNotifier()
	cfg := config.Default([]string{"eth0", "eth1"})
	cfg.Notify.MinOutageMinutes = 0
	cfg.Notify.Webhooks = []config.Webhook{{ID: "w1", Enabled: true, Format: "json", URL: "https://example.com"}}
	now := time.Now()
	n.observe(cfg, []WANStatus{{ID: "wan1", Name: "Fiber", State: "down", Disconnected: true}}, now)
	n.observe(cfg, []WANStatus{{ID: "wan1", Name: "Fiber", State: "down", Disconnected: true}}, now.Add(time.Hour))
	if len(n.queue) != 0 {
		t.Fatalf("queued %+v", n.queue[0].m)
	}
	n.observe(cfg, []WANStatus{{ID: "wan1", Name: "Fiber", State: "down"}}, now.Add(2*time.Hour))
	if len(n.queue) != 1 {
		t.Fatal("a real outage was not reported")
	}
}
