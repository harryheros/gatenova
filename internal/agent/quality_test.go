package agent

import (
	"encoding/json"
	"gatenova/internal/config"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// Probes land in 5-minute and hourly buckets: latency and jitter are
// averaged over answers, loss over probes sent while the line was up, and
// probes while it was down count as outage time.
func TestQualityBuckets(t *testing.T) {
	q := newQuality("")
	loc := time.UTC
	t0 := time.Date(2026, 3, 1, 10, 0, 0, 0, loc)
	iv := 5 * time.Second
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	q.record("wan1", true, true, 10, iv, at(0), loc)
	q.record("wan1", true, true, 14, iv, at(5), loc)
	q.record("wan1", true, false, 0, iv, at(10), loc)
	q.record("wan1", true, true, 12, iv, at(15), loc)
	q.record("wan1", false, false, 0, iv, at(20), loc)
	q.record("wan1", false, false, 0, iv, at(25), loc)
	q.record("wan1", true, true, 30, iv, at(30), loc) // after the gap: no jitter step
	h := q.History("wan1", false, at(35), loc)
	if len(h.Points) != qualityFineN || h.Step != 300 {
		t.Fatalf("%d points, step %d", len(h.Points), h.Step)
	}
	p := h.Points[len(h.Points)-1]
	want := QualityPoint{T: t0.Unix(), LatencyMs: 16.5, MaxMs: 30, JitterMs: 3, LossPct: 20, DownSec: 10, Probes: 5}
	if p != want {
		t.Fatalf("open bucket %+v, want %+v", p, want)
	}
	if h.Summary.Probes != 5 || h.Summary.T != t0.Unix()-(qualityFineN-1)*300 {
		t.Fatalf("summary %+v", h.Summary)
	}
	// Ten minutes on: that bucket is closed and still there, the open
	// one is empty, and the week view has it all in the 10:00 hour.
	q.record("wan1", true, true, 20, iv, at(600), loc)
	h = q.History("wan1", false, at(601), loc)
	n := len(h.Points)
	if h.Points[n-3] != want || h.Points[n-2].Probes != 0 || h.Points[n-1].LatencyMs != 20 {
		t.Fatalf("after 10 min: %+v %+v %+v", h.Points[n-3], h.Points[n-2], h.Points[n-1])
	}
	if h.Summary.Probes != 6 || h.Summary.DownSec != 10 || h.Summary.MaxMs != 30 {
		t.Fatalf("summary %+v", h.Summary)
	}
	w := q.History("wan1", true, at(601), loc)
	if len(w.Points) != qualityCoarseN || w.Step != 3600 {
		t.Fatalf("%d points, step %d", len(w.Points), w.Step)
	}
	if hp := w.Points[len(w.Points)-1]; hp.Probes != 6 || hp.T != t0.Unix() || hp.LossPct != 16.67 {
		t.Fatalf("hour %+v", hp)
	}
	for i := 0; i < 4000; i++ {
		q.record("wan1", true, true, 20, iv, at(601+i), loc)
	}
	if p := q.History("wan1", true, at(5000), loc).Summary; p.LossPct != 0.02 {
		t.Fatalf("1 of %d lost: %v%%", p.Probes, p.LossPct)
	}
	if q.History("nope", false, at(601), loc).Summary.Probes != 0 {
		t.Fatal("unknown WAN has history")
	}
}

// A day of 5-minute buckets and a week of hours, no more; a gap (GateNova
// off) leaves empty points, not shifted ones.
func TestQualityTrims(t *testing.T) {
	q := newQuality("")
	loc := time.UTC
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, loc)
	for m := 0; m < 9*24*60; m += 5 {
		if m >= 2*24*60 && m < 3*24*60 {
			continue // a day off
		}
		q.record("wan1", true, true, 10, 5*time.Second, t0.Add(time.Duration(m)*time.Minute), loc)
	}
	w := q.wans["wan1"]
	if len(w.Fine) != qualityFineN-1 || len(w.Coarse) > qualityCoarseN-1 {
		t.Fatalf("kept %d fine, %d coarse", len(w.Fine), len(w.Coarse))
	}
	now := t0.Add(9*24*time.Hour - time.Minute)
	day := q.History("wan1", false, now, loc)
	for _, p := range day.Points {
		if p.Probes != 1 {
			t.Fatalf("day point %+v", p)
		}
	}
	week := q.History("wan1", true, now, loc)
	empty := 0
	for i, p := range week.Points {
		if p.T != week.Points[0].T+int64(i)*3600 {
			t.Fatalf("point %d at %d", i, p.T)
		}
		if p.Probes == 0 {
			empty++
		}
	}
	if empty != 24 {
		t.Fatalf("%d empty hours, want the day off", empty)
	}
}

// Hours follow the router's time zone, including half-hour ones.
func TestQualityHoursFollowTimeZone(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skip(err)
	}
	q := newQuality("")
	now := time.Date(2026, 3, 1, 10, 40, 0, 0, loc)
	q.record("wan1", true, true, 10, 5*time.Second, now, loc)
	w := q.History("wan1", true, now, loc)
	if got := w.Points[len(w.Points)-1].T; got != time.Date(2026, 3, 1, 10, 0, 0, 0, loc).Unix() {
		t.Fatalf("hour starts at %v", time.Unix(got, 0).In(loc))
	}
}

func TestQualitySavedAndForgotten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wan-quality.json")
	q := newQuality(path)
	loc := time.UTC
	now := time.Date(2026, 3, 1, 10, 0, 0, 0, loc)
	q.record("wan1", true, true, 10, 5*time.Second, now, loc)
	q.record("wan2", true, false, 0, 5*time.Second, now, loc)
	if err := q.save(); err != nil {
		t.Fatal(err)
	}
	r := newQuality(path)
	if err := r.load(); err != nil {
		t.Fatal(err)
	}
	if p := r.History("wan2", false, now, loc).Summary; p.LossPct != 100 {
		t.Fatalf("wan2 after load %+v", p)
	}
	if r.wans["wan1"].Last != 0 {
		t.Fatal("jitter baseline survived a restart")
	}
	r.keep(map[string]bool{"wan1": true})
	if _, ok := r.wans["wan2"]; ok {
		t.Fatal("removed WAN kept")
	}
	if err := newQuality(filepath.Join(t.TempDir(), "none")).load(); err == nil {
		t.Fatal("missing file loaded")
	}
}

// The health loop records what it probes: dry-run lines answer.
func TestHealthRecordsQuality(t *testing.T) {
	k := &ruleKernel{Dry: &Dry{Root: t.TempDir()}}
	h := twoWANHealth(k)
	h.cfg = config.Default([]string{"eth0", "eth1"})
	h.tick()
	h.tick()
	loc := time.UTC
	p := h.a.quality.History("wan1", false, time.Now(), loc).Summary
	if p.Probes+p.DownSec == 0 {
		t.Fatalf("nothing recorded: %+v", p)
	}
}

func TestWANQualityAPI(t *testing.T) {
	a, _ := newDry(t)
	srv := httptest.NewServer(a.Handler())
	defer srv.Close()
	get := func(q string) (int, QualityHistory) {
		resp, err := http.Get(srv.URL + "/v1/status/wan-quality?" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var h QualityHistory
		_ = json.NewDecoder(resp.Body).Decode(&h)
		return resp.StatusCode, h
	}
	wan := a.running.WANs[0].ID
	if code, h := get("wan=" + wan); code != 200 || h.Step != 300 || len(h.Points) != qualityFineN {
		t.Fatalf("24h: %d %d %d", code, h.Step, len(h.Points))
	}
	if code, h := get("wan=" + wan + "&range=7d"); code != 200 || h.Step != 3600 || len(h.Points) != qualityCoarseN {
		t.Fatalf("7d: %d %d %d", code, h.Step, len(h.Points))
	}
	if code, _ := get("wan=" + wan + "&range=1y"); code != 400 {
		t.Fatalf("bad range: %d", code)
	}
	if code, _ := get("wan=nope"); code != 404 {
		t.Fatalf("unknown WAN: %d", code)
	}
}
