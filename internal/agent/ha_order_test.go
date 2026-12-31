package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"gatenova/internal/config"
)

const haTestSecret = "0123456789abcdef0123456789abcdef"

// haPair is a standby and the configuration of its primary.
func haPair(t *testing.T) (*Agent, *config.Config) {
	t.Helper()
	a, _ := newDry(t)
	a.running.HA = config.HA{Enabled: true, Role: config.HARoleStandby, SyncInterface: "lan", PeerAddress: "192.168.1.2", SharedSecret: haTestSecret,
		VirtualIPs: []config.HAVirtualIP{{Interface: "lan", Address: "192.168.1.254/24"}}}
	a.running.Normalize()
	p := a.running.Clone()
	p.HA.Role, p.HA.PeerAddress = config.HARolePrimary, "192.168.1.1"
	p.LANs[0].Address = "192.168.1.2/24"
	return a, p
}

func pushTo(t *testing.T, a *Agent, env haEnvelope) *httptest.ResponseRecorder {
	t.Helper()
	b, err := encryptHAEnvelope(haTestSecret, env)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	a.handleHASyncPush(w, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(b)))
	return w
}

// A configuration that was held up on the way must not replace the newer one
// that arrived before it.
func TestHASyncRefusesOlderConfiguration(t *testing.T) {
	a, p := haPair(t)
	older := a.localHAEnvelope(p, true)
	next := withBlockRule(p)
	next.Normalize()
	newer := a.localHAEnvelope(next, true)
	if w := pushTo(t, a, newer); w.Code != http.StatusOK {
		t.Fatalf("newer: %d %s", w.Code, w.Body)
	}
	rules := len(a.running.Firewall.Rules)
	if rules != len(next.Firewall.Rules) {
		t.Fatalf("the newer one was not applied: %d rules", rules)
	}
	if w := pushTo(t, a, older); w.Code == http.StatusOK || len(a.running.Firewall.Rules) != rules {
		t.Errorf("the older one replaced it: %d, %d rules", w.Code, len(a.running.Firewall.Rules))
	}
	if st := a.HAStatus(); !st.InSync || st.LastError != "" {
		t.Errorf("the refusal shows as a problem: %+v", st)
	}
	// What comes next is taken again, also from a primary on 2.0.0, which
	// does not number its configurations.
	if w := pushTo(t, a, a.localHAEnvelope(p, true)); w.Code != http.StatusOK || len(a.running.Firewall.Rules) == rules {
		t.Errorf("a new configuration was refused: %d %s", w.Code, w.Body)
	}
	old := a.localHAEnvelope(next, true)
	old.Sequence = 0
	if w := pushTo(t, a, old); w.Code != http.StatusOK || len(a.running.Firewall.Rules) != rules {
		t.Errorf("a primary on 2.0.0 was refused: %d %s", w.Code, w.Body)
	}
}

// A primary whose clock was an hour ahead when it numbered a configuration,
// and which restarted with the right time, is listened to again soon.
func TestHASequenceFromWrongClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, p := haPair(t)
		ahead := a.localHAEnvelope(p, true)
		ahead.Sequence = time.Now().Add(time.Hour).UnixNano()
		if w := pushTo(t, a, ahead); w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		time.Sleep(2 * haReplayWindowSec * time.Second)
		env := a.localHAEnvelope(p, true)
		env.Sequence = time.Now().UnixNano()
		if w := pushTo(t, a, env); w.Code != http.StatusOK {
			t.Errorf("still refused after %d s: %s", 2*haReplayWindowSec, w.Body)
		}
	})
}

// Numbers never repeat or go back, however fast configurations follow and
// whatever the clock does.
func TestHASequenceAdvances(t *testing.T) {
	a, p := haPair(t)
	last := int64(0)
	for range 1000 {
		if s := a.localHAEnvelope(p, true).Sequence; s <= last {
			t.Fatalf("%d after %d", s, last)
		} else {
			last = s
		}
	}
	a.ha.sequence = time.Now().Add(time.Hour).UnixNano()
	if s := a.localHAEnvelope(p, true).Sequence; s <= time.Now().Add(59*time.Minute).UnixNano() {
		t.Error("the clock went back, and the number with it")
	}
	b, _ := json.Marshal(a.localHAEnvelope(p, false))
	if strings.Contains(string(b), "sequence") {
		t.Error("a heartbeat carries no configuration, so no number")
	}
}

// slowPeer is a standby that takes its time, and notes what it is sent.
type slowPeer struct {
	mu      sync.Mutex
	open    int
	most    int
	rules   []int
	release chan struct{}
}

func (p *slowPeer) RoundTrip(req *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(req.Body)
	req.Body.Close()
	env, err := decryptHAEnvelope(haTestSecret, b, time.Now())
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.open++
	p.most = max(p.most, p.open)
	p.rules = append(p.rules, len(env.Config.Firewall.Rules))
	p.mu.Unlock()
	<-p.release
	p.mu.Lock()
	p.open--
	p.mu.Unlock()
	return nil, errors.New("no answer")
}

// Changes in quick succession go out one after the other, and those that
// waited go out as one: the newest.
func TestHAPushesOneAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, d := newDry(t)
		a.running.HA = config.HA{Enabled: true, Role: config.HARolePrimary, PeerAddress: "192.168.1.2", SyncPort: 9443, SharedSecret: haTestSecret}
		a.sys = liveDry{d}
		peer := &slowPeer{release: make(chan struct{})}
		old := http.DefaultTransport
		http.DefaultTransport = peer
		defer func() { http.DefaultTransport = old }()
		change := func() {
			a.mu.Lock()
			a.running = withBlockRule(a.running)
			a.syncCommittedLocked()
			a.mu.Unlock()
			synctest.Wait()
		}
		first := len(a.running.Firewall.Rules) + 1
		for range 5 {
			change()
		}
		for range 5 {
			select {
			case peer.release <- struct{}{}:
			default:
			}
			synctest.Wait()
		}
		if peer.most != 1 {
			t.Errorf("%d at the same time", peer.most)
		}
		if len(peer.rules) != 2 || peer.rules[0] != first || peer.rules[1] != first+4 {
			t.Errorf("sent configurations with %v rules, want the first (%d) and the last (%d)", peer.rules, first, first+4)
		}
	})
}
