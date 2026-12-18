package agent

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

// ruleKernel is a dry system that keeps ip rules like the kernel does:
// identical rules are refused, `del priority N` removes the first match.
type ruleKernel struct {
	*Dry
	mu    sync.Mutex
	rules []string // "<prio> <selector>"
}

func (k *ruleKernel) Run(name string, args ...string) (string, error) {
	if name != "ip" || len(args) < 5 || args[1] != "rule" {
		return k.Dry.Run(name, args...)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	prio, sel := args[4], strings.Join(args[5:], " ")
	switch args[2] {
	case "add":
		r := prio + " " + sel
		for _, x := range k.rules {
			if x == r {
				return "", errors.New("RTNETLINK answers: File exists")
			}
		}
		k.rules = append(k.rules, r)
	case "del":
		for i, x := range k.rules {
			p, s, _ := strings.Cut(x, " ")
			if p == prio && (sel == "" || s == sel) {
				k.rules = append(k.rules[:i], k.rules[i+1:]...)
				return "", nil
			}
		}
		return "", errors.New("RTNETLINK answers: No such file or directory")
	}
	return "", nil
}

func (k *ruleKernel) at(prio int) []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for _, x := range k.rules {
		if p, s, _ := strings.Cut(x, " "); p == fmt.Sprint(prio) {
			out = append(out, s)
		}
	}
	return out
}

func twoWANHealth(k *ruleKernel) *Health {
	h := NewHealth(New(k, "test"))
	for i, id := range []string{"wan1", "wan2"} {
		h.wans[id] = &wanState{up: true, plan: gen.WANPlan{ID: id, Index: i + 1, Mark: uint32(i + 1),
			Table: 101 + i, Priority: i + 1, Enabled: true}}
		h.order = append(h.order, id)
	}
	return h
}

// The router's own traffic must follow the best WAN even if rules from an
// earlier run or a lost update are still in the kernel.
func TestRulesReplaceStaleOnes(t *testing.T) {
	k := &ruleKernel{Dry: &Dry{Root: t.TempDir()}}
	k.rules = []string{"40000 lookup 102", "40000 lookup 101"}
	h := twoWANHealth(k)
	h.reconcileRules()
	if got := k.at(gen.RulePrioLast); len(got) != 1 || got[0] != "lookup 101" {
		t.Fatalf("rules at %d = %q, want only lookup 101", gen.RulePrioLast, got)
	}
}

// Health checks, PPP hooks and applies reconcile at the same time; the
// kernel must end up with exactly one rule per priority.
func TestRulesConcurrentReconcile(t *testing.T) {
	k := &ruleKernel{Dry: &Dry{Root: t.TempDir()}}
	h := twoWANHealth(k)
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			h.mu.Lock()
			h.wans["wan1"].up = i%2 == 0
			h.mu.Unlock()
			h.reconcileRules()
		}(i)
	}
	wg.Wait()
	h.mu.Lock()
	h.wans["wan1"].up = true
	h.mu.Unlock()
	h.reconcileRules()
	for _, p := range []int{gen.RulePrioMain, gen.RulePrioMark + 1, gen.RulePrioMark + 2, gen.RulePrioLast} {
		if got := k.at(p); len(got) != 1 {
			t.Errorf("rules at %d = %q, want exactly one", p, got)
		}
	}
	if got := k.at(gen.RulePrioLast); len(got) == 0 || got[0] != "lookup 101" {
		t.Errorf("router traffic uses %q, want lookup 101", got)
	}
}

func TestLineQualityHistory(t *testing.T) {
	st := &wanState{}
	for i := 0; i < historyLen+15; i++ {
		st.record(i%10 != 9, 10+float64(i%2)) // 10, 11, 10, 11 … every tenth lost
	}
	if len(st.history) != historyLen {
		t.Fatalf("%d kept, want the last %d", len(st.history), historyLen)
	}
	if last := st.history[len(st.history)-1]; last != 10 { // probe 74: even, answered
		t.Fatalf("newest %v, history %v", last, st.history)
	}
	lost := 0
	for _, v := range st.history {
		if v < 0 {
			lost++
		}
	}
	if lost != 6 {
		t.Fatalf("%d lost probes kept, want 6", lost)
	}
	// Answers alternate 10/11 ms; a lost probe in between is skipped, so
	// the step across it is 10→11 or 11→10 as well, or 0 when it joins equal values.
	if j := jitter(st.history); j < 0.85 || j > 1 {
		t.Fatalf("jitter %v", j)
	}
	if jitter(nil) != 0 || jitter([]float64{-1, 5, -1}) != 0 {
		t.Fatal("no jitter without two answers")
	}
}

func TestStatusCarriesLineQuality(t *testing.T) {
	k := &ruleKernel{Dry: &Dry{Root: t.TempDir()}}
	h := twoWANHealth(k)
	h.mu.Lock()
	for _, v := range []float64{5, 7, -1, 6} {
		h.wans["wan1"].record(v >= 0, v)
	}
	h.mu.Unlock()
	for _, w := range h.Status(nil) {
		if w.ID == "wan1" {
			if len(w.History) != 4 || w.History[2] != -1 || w.JitterMs != 1.5 {
				t.Fatalf("%+v", w)
			}
			return
		}
	}
	t.Fatal("wan1 missing")
}

// liveSys acts like a real system (DryRun false) without touching one:
// every command succeeds except ping, which gets no answer.
type liveSys struct{ *Dry }

func (liveSys) DryRun() bool { return false }
func (l liveSys) Run(name string, args ...string) (string, error) {
	if name == "ping" {
		return "", errors.New("no answer")
	}
	return "", nil
}
func (l liveSys) RunStdin(_ string, _ string, _ ...string) (string, error) { return "", nil }

// Applies (Reconfigure), health checks (tick) and the PPP hook (PPPUp) run
// on different goroutines. Run them together under -race: the probes must
// work on their own copy of each WAN's plan, and the PPP session state must
// only be touched under the lock.
func TestHealthReconfigureDuringChecks(t *testing.T) {
	a := New(liveSys{&Dry{Root: t.TempDir()}}, "test")
	h := a.health
	cfg := config.Default([]string{"eth0", "eth1"})
	plans := func(n int) *gen.Output {
		out := &gen.Output{}
		for i, id := range []string{"wan1", "wan2"} {
			// lo exists everywhere, so the PPP setup path really runs.
			out.WANs = append(out.WANs, gen.WANPlan{ID: id, Index: i + 1, Mark: uint32(i + 1), Table: 101 + i,
				IfName: "lo", Lower: "lo", Type: config.WANPPPoE, Priority: i + 1 + n%2, Enabled: true,
				Monitor: []string{"192.0.2.1"}})
		}
		return out
	}
	h.Reconfigure(cfg, plans(0))
	var wg sync.WaitGroup
	stop := make(chan struct{})
	run := func(f func(int)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				f(n)
			}
		}()
	}
	run(func(n int) { h.Reconfigure(cfg, plans(n)) })
	run(func(int) { h.tick() })
	run(func(n int) { h.PPPUp("wan1", []string{fmt.Sprintf("192.0.2.%d", n%250+1)}) })
	run(func(int) { _ = h.Status(nil); _ = h.HealthySet() })
	time.Sleep(1500 * time.Millisecond)
	close(stop)
	wg.Wait()
}

// The sets of WAN networks are interval sets: no duplicates, nothing
// inside another entry.
func TestMergePrefixes(t *testing.T) {
	var in []netip.Prefix
	for _, s := range []string{"192.168.0.0/24", "10.0.0.0/8", "10.1.2.0/24", "192.168.0.0/24", "2001:db8::/64", "2001:db8::/48"} {
		in = append(in, netip.MustParsePrefix(s))
	}
	var got []string
	for _, p := range mergePrefixes(in) {
		got = append(got, p.String())
	}
	if strings.Join(got, " ") != "10.0.0.0/8 192.168.0.0/24 2001:db8::/48" {
		t.Errorf("merged = %v", got)
	}
}
