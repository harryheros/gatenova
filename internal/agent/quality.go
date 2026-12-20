package agent

import (
	"encoding/json"
	"math"
	"os"
	"sync"
	"time"
)

// Line quality history: the WAN probes the health loop already sends,
// summed into 5-minute buckets for the last day and hourly buckets for the
// last week. Nothing extra goes on the wire. Probes while a line is down
// count as outage time, not as loss: loss is what a working line drops.

const QualityPath = "/var/lib/gatenova/wan-quality.json"

const (
	qualityFineStep = 5 * 60 // seconds per fine bucket
	qualityFineN    = 24 * 60 * 60 / qualityFineStep
	qualityCoarseN  = 7 * 24 // hourly buckets
)

// qBucket sums one period's probes; short JSON names keep the file small.
type qBucket struct {
	T     int64   `json:"t"`  // unix start
	Sent  int     `json:"n"`  // probes while the line was up
	Lost  int     `json:"l"`  // of those, unanswered
	Sum   float64 `json:"s"`  // latency of the answered ones, ms
	Max   float64 `json:"x"`  // slowest answer, ms
	Jit   float64 `json:"j"`  // summed change between consecutive answers, ms
	JitN  int     `json:"jn"` // how many changes Jit sums
	DownS int     `json:"d"`  // seconds the line was down
}

func (b *qBucket) add(o qBucket) {
	b.Sent += o.Sent
	b.Lost += o.Lost
	b.Sum += o.Sum
	b.Max = math.Max(b.Max, o.Max)
	b.Jit += o.Jit
	b.JitN += o.JitN
	b.DownS += o.DownS
}

type wanQuality struct {
	Fine   []qBucket `json:"fine"`   // newest last, the last day
	Coarse []qBucket `json:"coarse"` // newest last, the last week
	Cur5   qBucket   `json:"cur5"`   // the open 5 minutes
	Cur60  qBucket   `json:"cur60"`  // the open hour
	Last   float64   `json:"last"`   // the last answer's latency, for jitter; 0 = none
}

type Quality struct {
	mu   sync.Mutex
	path string
	wans map[string]*wanQuality
}

func newQuality(path string) *Quality {
	return &Quality{path: path, wans: map[string]*wanQuality{}}
}

// record adds one probe of a WAN: up says whether the line was up when it
// was sent, interval is the time until the next one.
func (q *Quality) record(id string, up, ok bool, latency float64, interval time.Duration, now time.Time, loc *time.Location) {
	q.mu.Lock()
	defer q.mu.Unlock()
	w := q.wans[id]
	if w == nil {
		w = &wanQuality{}
		q.wans[id] = w
	}
	w.rollover(now, loc)
	var p qBucket
	switch {
	case !up:
		p.DownS = int(interval.Round(time.Second) / time.Second)
		w.Last = 0 // a gap is no change in latency
	case !ok:
		p.Sent, p.Lost = 1, 1
	default:
		p.Sent, p.Sum, p.Max = 1, latency, latency
		if w.Last > 0 {
			p.Jit, p.JitN = math.Abs(latency-w.Last), 1
		}
		w.Last = latency
	}
	w.Cur5.add(p)
	w.Cur60.add(p)
}

// rollover closes the open buckets that now lies past; q.mu is held.
func (w *wanQuality) rollover(now time.Time, loc *time.Location) {
	t5 := now.Unix() - now.Unix()%qualityFineStep
	if w.Cur5.T == 0 {
		w.Cur5.T = t5
	} else if t5 != w.Cur5.T {
		if w.Cur5.Sent+w.Cur5.DownS > 0 {
			w.Fine = append(w.Fine, w.Cur5)
		}
		w.Fine = keepSince(w.Fine, t5-qualityFineN*qualityFineStep)
		w.Cur5 = qBucket{T: t5}
	}
	t60 := hourStart(now, loc)
	if w.Cur60.T == 0 {
		w.Cur60.T = t60
	} else if t60 != w.Cur60.T {
		if w.Cur60.Sent+w.Cur60.DownS > 0 {
			w.Coarse = append(w.Coarse, w.Cur60)
		}
		w.Coarse = keepSince(w.Coarse, t60-qualityCoarseN*3600)
		w.Cur60 = qBucket{T: t60}
	}
}

// keepSince drops buckets that began at or before from; after downtime
// there are gaps rather than empty buckets.
func keepSince(bs []qBucket, from int64) []qBucket {
	keep := bs[:0]
	for _, b := range bs {
		if b.T > from {
			keep = append(keep, b)
		}
	}
	return keep
}

// keep forgets WANs that are no longer configured.
func (q *Quality) keep(ids map[string]bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for id := range q.wans {
		if !ids[id] {
			delete(q.wans, id)
		}
	}
}

// QualityPoint is one bucket as the web interface shows it. Latency and
// jitter are averages over the answered probes; Probes is how many were
// sent while the line was up.
type QualityPoint struct {
	T         int64   `json:"t"`
	LatencyMs float64 `json:"latency_ms"`
	MaxMs     float64 `json:"max_ms"`
	JitterMs  float64 `json:"jitter_ms"`
	LossPct   float64 `json:"loss_pct"`
	DownSec   int     `json:"down_sec"`
	Probes    int     `json:"probes"`
}

func (b qBucket) point() QualityPoint {
	p := QualityPoint{T: b.T, MaxMs: round1(b.Max), DownSec: b.DownS, Probes: b.Sent}
	if ok := b.Sent - b.Lost; ok > 0 {
		p.LatencyMs = round1(b.Sum / float64(ok))
	}
	if b.JitN > 0 {
		p.JitterMs = round1(b.Jit / float64(b.JitN))
	}
	if b.Sent > 0 {
		// Two decimals: a week of probes has 120,000 of them, and a few
		// lost ones should not round away to 0%.
		p.LossPct = float64(int(float64(b.Lost)*10000/float64(b.Sent)+0.5)) / 100
	}
	return p
}

// QualityHistory is one WAN's line quality over a period: every bucket in
// order, oldest first, the open one last (empty ones too, so the chart's
// time axis is even), and the whole period summed up.
type QualityHistory struct {
	Step    int            `json:"step"` // seconds per point
	Points  []QualityPoint `json:"points"`
	Summary QualityPoint   `json:"summary"`
}

// History is the last day in 5-minute steps (week false) or the last week
// in hours.
func (q *Quality) History(id string, week bool, now time.Time, loc *time.Location) QualityHistory {
	q.mu.Lock()
	defer q.mu.Unlock()
	w := q.wans[id]
	if w == nil {
		w = &wanQuality{}
	}
	var h QualityHistory
	var cur, step int64
	var n int
	var closed []qBucket
	var open qBucket
	if week {
		cur, step, n, closed, open = hourStart(now, loc), 3600, qualityCoarseN, w.Coarse, w.Cur60
	} else {
		cur, step, n, closed, open = now.Unix()-now.Unix()%qualityFineStep, qualityFineStep, qualityFineN, w.Fine, w.Cur5
	}
	h.Step = int(step)
	var sum qBucket
	for i := n - 1; i >= 0; i-- {
		b := qBucket{T: cur - int64(i)*step}
		if open.T == b.T {
			b = open
		} else {
			for _, c := range closed {
				if c.T == b.T {
					b = c
				}
			}
		}
		sum.add(b)
		h.Points = append(h.Points, b.point())
	}
	h.Summary = sum.point()
	h.Summary.T = cur - int64(n-1)*step
	return h
}

// SaveState writes what is kept in memory between saves, device usage and
// line quality, before a reboot or when the agent is stopped.
func (a *Agent) SaveState() {
	if a.sys.DryRun() {
		return
	}
	_ = a.usage.save()
	_ = a.quality.save()
}

func (q *Quality) save() error {
	q.mu.Lock()
	b, err := json.Marshal(q.wans)
	q.mu.Unlock()
	if err != nil {
		return err
	}
	return atomicWrite(q.path, b, 0o600)
}

func (q *Quality) load() error {
	b, err := os.ReadFile(q.path)
	if err != nil {
		return err
	}
	var m map[string]*wanQuality
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for id, w := range m {
		if w != nil {
			w.Last = 0 // the line may have changed while GateNova was off
			q.wans[id] = w
		}
	}
	return nil
}
