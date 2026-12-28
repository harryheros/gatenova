package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"testing/synctest"

	"gatenova/internal/config"
)

func draftRequest(a *Agent, method, path, id string, body any) (int, string) {
	data, _ := json.Marshal(body)
	r := httptest.NewRequest(method, "/v1/"+path, bytes.NewReader(data))
	if id != "" {
		r.Header.Set("X-GateNova-Version", id)
	}
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func draftID(a *Agent) string {
	b, _ := json.Marshal(a.State())
	var s struct {
		ID string `json:"draft_id"`
	}
	json.Unmarshal(b, &s)
	return s.ID
}

func TestDraftVersions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, d := newDry(t)
		c := withBlockRule(a.State().Running)
		first := draftID(a)
		if first == "" {
			t.Error("missing draft ID")
			first = "stale"
		}
		if status, _ := draftRequest(a, "PUT", "candidate", first, c); status != 200 {
			t.Errorf("save %d", status)
		}
		id := draftID(a)
		if id == first {
			t.Error("save reused ID")
		}
		h, err := a.store.addHistory(c, nil, "", "")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(c)
		for _, tc := range []struct {
			method, path string
			body         any
		}{
			{"PUT", "candidate", a.State().Running}, {"POST", "discard", nil}, {"POST", "apply", nil}, {"POST", fmt.Sprintf("history/%d/restore", h.ID), nil}, {"POST", "system/backup/restore", map[string]string{"data": string(raw)}},
		} {
			before, _ := json.Marshal(a.State())
			status, _ := draftRequest(a, tc.method, tc.path, first, tc.body)
			after, _ := json.Marshal(a.State())
			if status != 409 || !bytes.Equal(before, after) {
				t.Errorf("%s stale status %d", tc.path, status)
			}
		}
		if id == "" {
			return
		}
		b := New(d, "test")
		if err := b.Load(); err != nil || draftID(b) == id {
			t.Fatal("restart reused ID", err)
		}
		for _, path := range []string{"discard", fmt.Sprintf("history/%d/restore", h.ID), "system/backup/restore"} {
			old := draftID(a)
			if status, _ := draftRequest(a, "POST", path, old, map[string]string{"data": string(raw)}); status != 200 || draftID(a) == old {
				t.Fatalf("%s %d", path, status)
			}
		}
		apply := func() string {
			status, body := draftRequest(a, "POST", "apply", draftID(a), nil)
			var r struct{ Confirm struct{ ID string } }
			if status != 200 || json.Unmarshal([]byte(body), &r) != nil || r.Confirm.ID == "" {
				t.Fatalf("apply %d %.100s", status, body)
			}
			return r.Confirm.ID
		}
		old := apply()
		if status, _ := draftRequest(a, "POST", "revert", old, nil); status != 200 {
			t.Fatal(status)
		}
		next := apply()
		for _, p := range []string{"confirm", "revert"} {
			if status, _ := draftRequest(a, "POST", p, old, nil); status != 409 || a.State().Confirm == nil {
				t.Fatal(p, status)
			}
		}
		if status, _ := draftRequest(a, "POST", "confirm", next, nil); status != 200 {
			t.Fatal(status)
		}
		if status, _ := draftRequest(a, "POST", "discard", "", nil); status != 200 {
			t.Fatal("legacy", status)
		}
		synctest.Wait()
	})
}

func TestDraftRace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := newDry(t)
		id := draftID(a)
		done := make(chan int, 2)
		for _, tz := range []string{"Europe/Paris", "UTC"} {
			c := a.State().Candidate.Clone()
			c.System.Timezone = tz
			go func() { s, _ := draftRequest(a, "PUT", "candidate", id, c); done <- s }()
		}
		x, y := <-done, <-done
		if x+y != 609 {
			t.Fatalf("save responses %d %d", x, y)
		}
	})
}

func TestDraftHAAndConsole(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := newDry(t)
		orig := a.State().Running.Clone()
		if err := a.SetCandidate(withBlockRule(orig)); err != nil {
			t.Fatal(err)
		}
		old := draftID(a)
		orig.Management.HTTPSPort = 8443
		if status, _ := draftRequest(a, "POST", "console-apply", "", orig); status != 200 || a.State().Confirm != nil || a.State().Running.Management.HTTPSPort != 8443 || draftID(a) == old || len(a.State().Running.Firewall.Rules) != len(orig.Firewall.Rules) {
			t.Fatalf("console %d", status)
		}
		synctest.Wait()
		c := a.running.Clone()
		c.HA = config.HA{Enabled: true, Role: config.HARoleStandby, SyncInterface: "lan", PeerAddress: "192.168.1.2", SharedSecret: "0123456789abcdef0123456789abcdef", VirtualIPs: []config.HAVirtualIP{{Interface: "lan", Address: "192.168.1.254/24"}}}
		c.Normalize()
		a.running = c
		p := c.Clone()
		p.HA.Role = config.HARolePrimary
		p.HA.PeerAddress = "192.168.1.1"
		p.LANs[0].Address = "192.168.1.2/24"
		p.System.Timezone = "Europe/Paris"
		old = draftID(a)
		if err := a.applyHASyncedConfig(haEnvelope{Role: p.HA.Role, Config: p}); err != nil || draftID(a) == old {
			t.Fatal("HA sync", err)
		}
		synctest.Wait()
	})
}

func TestDraftConflictPrecedence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := newDry(t)
		for _, p := range []string{"history/9999/restore", "system/backup/restore"} {
			if code, _ := draftRequest(a, "POST", p, "stale", nil); code != 409 {
				t.Errorf("%s %d", p, code)
			}
		}
		if err := a.SetCandidate(withBlockRule(a.State().Running)); err != nil {
			t.Fatal(err)
		}
		r, err := a.Apply()
		if err != nil {
			t.Fatal(err)
		}
		a.confirmTimeout(a.pending)
		code, body := draftRequest(a, "POST", "confirm", r.Confirm.ID, nil)
		if code != 409 || !bytes.Contains([]byte(body), []byte("rolled back")) {
			t.Error(code, body)
		}
	})
}
