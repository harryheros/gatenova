package agent

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gatenova/internal/config"
)

func TestPauseEnd(t *testing.T) {
	taipei, err := time.LoadLocation("Asia/Taipei")
	if err != nil {
		t.Skip(err)
	}
	at := func(s string) time.Time { x, _ := time.ParseInLocation("2006-01-02 15:04", s, taipei); return x }
	for _, tc := range []struct {
		req  PauseRequest
		now  string
		want string // "" until resumed, "error"
	}{
		{PauseRequest{Minutes: 30}, "2026-03-02 21:00", "2026-03-02 21:30"},
		{PauseRequest{Until: "morning"}, "2026-03-02 21:00", "2026-03-03 07:00"},
		{PauseRequest{Until: "morning"}, "2026-03-03 01:00", "2026-03-03 07:00"}, // after midnight: this morning
		{PauseRequest{Until: "morning"}, "2026-03-03 07:00", "2026-03-04 07:00"},
		{PauseRequest{}, "2026-03-02 21:00", ""},
		{PauseRequest{Minutes: -5}, "2026-03-02 21:00", "error"},
		{PauseRequest{Minutes: 7*24*60 + 1}, "2026-03-02 21:00", "error"},
		{PauseRequest{Until: "tonight"}, "2026-03-02 21:00", "error"},
	} {
		end, err := pauseEnd(tc.req, at(tc.now), taipei)
		switch {
		case tc.want == "error":
			if err == nil {
				t.Errorf("%+v at %s: no error", tc.req, tc.now)
			}
		case err != nil:
			t.Errorf("%+v at %s: %v", tc.req, tc.now, err)
		case tc.want == "" && !end.IsZero(), tc.want != "" && !end.Equal(at(tc.want)):
			t.Errorf("%+v at %s: %v, want %s", tc.req, tc.now, end, tc.want)
		}
	}
}

// pauseSys is a live system with one LAN device and its connections.
type pauseSys struct {
	*Dry
	mu      sync.Mutex
	nft     []string
	deleted []string
}

const pauseNeigh = "192.168.1.60 dev eth1 lladdr aa:bb:cc:00:00:60 REACHABLE\n2001:db8:1::60 dev eth1 lladdr aa:bb:cc:00:00:60 STALE\n192.168.1.61 dev eth1 lladdr aa:bb:cc:00:00:61 REACHABLE\n"
const pauseCT4 = `ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.1.60 dst=198.51.100.10 sport=50000 dport=443 src=198.51.100.10 dst=203.0.113.2 sport=443 dport=50000 [ASSURED] mark=1 use=1
ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.1.60 dst=192.168.1.61 sport=50001 dport=8009 src=192.168.1.61 dst=192.168.1.60 sport=8009 dport=50001 [ASSURED] mark=0 use=1
ipv4 2 udp 17 20 src=192.168.1.60 dst=192.168.1.1 sport=5353 dport=53 src=192.168.1.1 dst=192.168.1.60 sport=53 dport=5353 mark=0 use=1
ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.1.61 dst=198.51.100.10 sport=50002 dport=443 src=198.51.100.10 dst=203.0.113.2 sport=443 dport=50002 [ASSURED] mark=1 use=1
`
const pauseCT6 = `ipv6 10 tcp 6 431999 ESTABLISHED src=2001:db8:1::60 dst=2001:db8:ff::10 sport=50003 dport=443 src=2001:db8:ff::10 dst=2001:db8:1::60 sport=443 dport=50003 [ASSURED] mark=1 use=1
`

func (*pauseSys) DryRun() bool { return false }
func (s *pauseSys) Run(name string, args ...string) (string, error) {
	switch {
	case name == "ip" && slices.Contains(args, "neigh"):
		return pauseNeigh, nil
	case name == "conntrack" && slices.Contains(args, "-L") && slices.Contains(args, "ipv4"):
		return pauseCT4, nil
	case name == "conntrack" && slices.Contains(args, "-L"):
		return pauseCT6, nil
	case name == "conntrack" && slices.Contains(args, "-D"):
		s.mu.Lock()
		s.deleted = append(s.deleted, strings.Join(args, " "))
		s.mu.Unlock()
		return "1 flow entries have been deleted.", nil
	}
	return "", nil
}
func (s *pauseSys) RunStdin(stdin, name string, args ...string) (string, error) {
	if name == "nft" {
		s.mu.Lock()
		s.nft = append(s.nft, stdin)
		s.mu.Unlock()
	}
	return "", nil
}
func (s *pauseSys) take() (nft, deleted []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nft, deleted, s.nft, s.deleted = s.nft, s.deleted, nil, nil
	return nft, deleted
}

func pausedAgent(t *testing.T) (*Agent, *pauseSys) {
	t.Helper()
	sys := &pauseSys{Dry: &Dry{Root: t.TempDir()}}
	a := New(sys, "test")
	a.pause.path = filepath.Join(t.TempDir(), "paused.json")
	a.running = config.Default([]string{"eth0", "eth1"})
	a.running.System.Timezone = "UTC"
	return a, sys
}

// A pause goes to the kernel at once and closes the device's internet
// connections, IPv6 ones included; its local ones and other devices'
// carry on.
func TestPauseAndResume(t *testing.T) {
	a, sys := pausedAgent(t)
	if err := a.PauseDevice(PauseRequest{MAC: "AA-BB-CC-00-00-60", Minutes: 30}, "admin"); err != nil {
		t.Fatal(err)
	}
	nft, del := sys.take()
	if len(nft) != 1 || !strings.HasPrefix(nft[0], "flush set inet gatenova paused_macs\nadd element inet gatenova paused_macs { aa:bb:cc:00:00:60 timeout 1") {
		t.Fatalf("nft %q", nft)
	}
	if left, _ := time.ParseDuration(strings.Fields(nft[0])[13]); left < 29*time.Minute || left > 30*time.Minute {
		t.Errorf("timeout %v", left)
	}
	slices.Sort(del)
	want := []string{
		"-D -f ipv4 -p tcp -s 192.168.1.60 -d 198.51.100.10 --sport 50000 --dport 443",
		"-D -f ipv6 -p tcp -s 2001:db8:1::60 -d 2001:db8:ff::10 --sport 50003 --dport 443",
	}
	if !slices.Equal(del, want) {
		t.Fatalf("closed %q, want %q", del, want)
	}
	if until, ok := a.Paused("aa:bb:cc:00:00:60"); !ok || until < time.Now().Add(29*time.Minute).Unix() {
		t.Fatalf("paused %v until %d", ok, until)
	}
	var paused, closed bool
	for _, e := range a.events.List(10) {
		paused = paused || strings.HasPrefix(e.Text, "Internet paused for aa:bb:cc:00:00:60 until ") && strings.HasSuffix(e.Text, " by admin")
		closed = closed || e.Text == "Closed 2 internet connection(s) of aa:bb:cc:00:00:60"
	}
	if !paused || !closed {
		t.Errorf("events %+v", a.events.List(5))
	}
	// Kept on disk for a restart.
	b, _ := os.ReadFile(a.pause.path)
	if !strings.Contains(string(b), `"mac":"aa:bb:cc:00:00:60"`) {
		t.Errorf("saved %s", b)
	}
	// Until resumed: no timeout.
	if err := a.PauseDevice(PauseRequest{MAC: "aa:bb:cc:00:00:61"}, ""); err != nil {
		t.Fatal(err)
	}
	if nft, _ := sys.take(); len(nft) != 1 || !strings.Contains(nft[0], "aa:bb:cc:00:00:61 }") {
		t.Fatalf("nft %q", nft)
	}
	if err := a.ResumeDevice("aa:bb:cc:00:00:60", "admin"); err != nil {
		t.Fatal(err)
	}
	if nft, _ := sys.take(); len(nft) != 1 || nft[0] != "flush set inet gatenova paused_macs\nadd element inet gatenova paused_macs { aa:bb:cc:00:00:61 }\n" {
		t.Fatalf("after resume nft %q", nft)
	}
	if _, ok := a.Paused("aa:bb:cc:00:00:60"); ok {
		t.Fatal("still paused")
	}
	// A ruleset reload empties the set: it is filled again.
	a.pausesLoaded()
	if nft, _ := sys.take(); len(nft) != 1 || !strings.Contains(nft[0], "aa:bb:cc:00:00:61") {
		t.Fatalf("after reload nft %q", nft)
	}
	for _, bad := range []PauseRequest{{MAC: "nope"}, {MAC: "aa:bb:cc:00:00:60", Minutes: -1}} {
		if err := a.PauseDevice(bad, ""); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

// When its time is up the pause ends by itself, and a pause that is
// over when GateNova starts again is dropped.
func TestPauseEndsAndOutlivesRestart(t *testing.T) {
	a, _ := pausedAgent(t)
	a.pause.mu.Lock()
	e := pauseEntry{MAC: "aa:bb:cc:00:00:60", Until: time.Now().Add(1200 * time.Millisecond).Unix(), Name: "tablet"}
	if time.Until(time.Unix(e.Until, 0)) <= 0 {
		e.Until++
	}
	a.pause.list[e.MAC] = e
	a.armPauseLocked(e)
	a.pause.mu.Unlock()
	deadline := time.Now().Add(4 * time.Second)
	for {
		if _, ok := a.Paused(e.MAC); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the pause did not end")
		}
		time.Sleep(50 * time.Millisecond)
	}
	for i := 0; ; i++ {
		ended := false
		for _, ev := range a.events.List(5) {
			ended = ended || ev.Text == "Internet pause for tablet ended"
		}
		if ended {
			break
		}
		if i > 40 {
			t.Fatal("no event for the end")
		}
		time.Sleep(50 * time.Millisecond)
	}

	b, _ := json.Marshal([]pauseEntry{
		{MAC: "aa:bb:cc:00:00:60", Until: time.Now().Add(-time.Minute).Unix()},
		{MAC: "aa:bb:cc:00:00:61", Until: time.Now().Add(time.Hour).Unix()},
		{MAC: "aa:bb:cc:00:00:62"},
	})
	r, sys := pausedAgent(t)
	if err := os.WriteFile(r.pause.path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	r.loadPauses()
	if _, ok := r.Paused("aa:bb:cc:00:00:60"); ok {
		t.Error("an expired pause came back")
	}
	if _, ok := r.Paused("aa:bb:cc:00:00:61"); !ok {
		t.Error("a timed pause was lost")
	}
	if until, ok := r.Paused("aa:bb:cc:00:00:62"); !ok || until != 0 {
		t.Error("a pause until resumed was lost")
	}
	if nft, _ := sys.take(); len(nft) != 1 || !strings.Contains(nft[0], "aa:bb:cc:00:00:61 timeout 3") || strings.Contains(nft[0], ":60") {
		t.Errorf("nft %q", nft)
	}
}

func TestPauseAPI(t *testing.T) {
	a, _ := newDry(t)
	h := a.Handler()
	post := func(path, body string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", path, strings.NewReader(body)))
		return rec.Code
	}
	if c := post("/v1/devices/pause", `{"mac":"aa:bb:cc:00:00:60","minutes":60}`); c != 200 {
		t.Fatalf("pause: %d", c)
	}
	if _, ok := a.Paused("aa:bb:cc:00:00:60"); !ok {
		t.Fatal("not paused")
	}
	if c := post("/v1/devices/pause", `{"mac":"bad"}`); c != 400 {
		t.Fatalf("bad MAC: %d", c)
	}
	if c := post("/v1/devices/pause", `{"mac":"aa:bb:cc:00:00:60","until":"someday"}`); c != 400 {
		t.Fatalf("bad end: %d", c)
	}
	if c := post("/v1/devices/resume", `{"mac":"aa:bb:cc:00:00:60"}`); c != 200 {
		t.Fatalf("resume: %d", c)
	}
	if _, ok := a.Paused("aa:bb:cc:00:00:60"); ok {
		t.Fatal("still paused")
	}
}
