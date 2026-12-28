package agent

import (
	"fmt"
	"log/slog"
	"math"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

// WANStatus is the live state of one WAN, shown on the dashboard and
// the Gateways page.
type WANStatus struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	IfName    string   `json:"ifname"`
	Enabled   bool     `json:"enabled"`
	State     string   `json:"state"` // up | down | connecting | disabled
	Active    bool     `json:"active"`
	IPv4      string   `json:"ipv4"`
	IPv6      []string `json:"ipv6"`
	LatencyMs float64  `json:"latency_ms"`
	LossPct   float64  `json:"loss_pct"`
	// History holds the last probes, oldest first: the latency in ms, or
	// -1 for a probe that got no answer. JitterMs is the mean change in
	// latency between consecutive answers.
	History  []float64  `json:"history"`
	JitterMs float64    `json:"jitter_ms"`
	Since    *time.Time `json:"since,omitempty"`
	RxBps    float64    `json:"rx_bps"`
	TxBps    float64    `json:"tx_bps"`
	Priority int        `json:"priority"`
	Weight   int        `json:"weight"`
	// Disconnected: taken down by hand (State is "down"); Connect brings
	// it back, as does a reboot.
	Disconnected bool `json:"disconnected,omitempty"`
}

type wanState struct {
	plan     gen.WANPlan
	name     string
	up       bool
	known    bool
	fails    int
	oks      int
	latency  float64
	loss     float64
	window   []bool    // last probes, true = ok
	history  []float64 // last historyLen latencies, -1 = lost
	since    time.Time
	ifindex  int
	pppDNS   []string
	qosOnPPP bool
}

// historyLen probes are kept per WAN for the line quality chart (five
// minutes at the default interval).
const historyLen = 60

func (st *wanState) record(ok bool, latency float64) {
	v := -1.0
	if ok {
		v = round1(latency)
	}
	st.history = append(st.history, v)
	if n := len(st.history); n > historyLen {
		st.history = slices.Delete(st.history, 0, n-historyLen)
	}
}

// jitter is the mean absolute change between consecutive answered probes.
func jitter(h []float64) float64 {
	sum, n, prev := 0.0, 0, -1.0
	for _, v := range h {
		if v < 0 {
			continue
		}
		if prev >= 0 {
			sum += math.Abs(v - prev)
			n++
		}
		prev = v
	}
	if n == 0 {
		return 0
	}
	return sum / float64(n)
}

// Health probes every WAN, keeps policy routing in sync and moves traffic
// off lines that stop answering.
type Health struct {
	ruleWarning bool
	a           *Agent
	mu          sync.Mutex

	cfg      *config.Config
	out      *gen.Output
	wans     map[string]*wanState
	order    []string
	rules    map[int]string // installed ip rules by priority
	ruleMu   sync.Mutex     // one reconcileRules at a time
	pickMu   sync.Mutex     // one updatePick at a time: the last to run saw the latest state
	lastMap  string
	lastNets string // what the wan_nets sets hold
	wgUp     bool
	wgKnown  bool
	kick     chan struct{}
	loc      *time.Location // the router's time zone, for hourly quality buckets
	locName  string
	held     map[string]bool // WANs disconnected by hand: down, not probed, not an outage
}

func NewHealth(a *Agent) *Health {
	return &Health{a: a, wans: map[string]*wanState{}, rules: map[int]string{}, kick: make(chan struct{}, 1), held: map[string]bool{}}
}

// Hold marks a WAN disconnected by hand (on) or lets it be judged by its
// probes again (off). Traffic moves off a held line at once.
func (h *Health) Hold(id string, on bool) {
	h.mu.Lock()
	st := h.wans[id]
	if on {
		h.held[id] = true
		if st != nil && (st.up || !st.known) {
			st.up, st.known, st.since = false, true, time.Now()
		}
	} else {
		delete(h.held, id)
		if st != nil {
			st.known, st.fails, st.oks = false, 0, 0 // "connecting" until a probe says
		}
	}
	h.lastMap = ""
	configured := h.cfg != nil
	h.mu.Unlock()
	// New connections leave by the remaining lines from now on, not from
	// the health loop's next round.
	if configured {
		h.updatePick()
		h.reconcileRules()
	}
	select {
	case h.kick <- struct{}{}:
	default:
	}
}

// Held lists the WANs disconnected by hand.
func (h *Health) Held() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, id := range h.order {
		if h.held[id] {
			out = append(out, id)
		}
	}
	return out
}

func (h *Health) Reconfigure(cfg *config.Config, out *gen.Output) {
	h.mu.Lock()
	h.cfg, h.out = cfg, out
	next := map[string]*wanState{}
	h.order = nil
	for _, p := range out.WANs {
		st := h.wans[p.ID]
		if st == nil {
			st = &wanState{since: time.Now(), up: true}
		}
		st.plan = p
		if w := cfg.FindWAN(p.ID); w != nil {
			st.name = w.Name
		}
		next[p.ID] = st
		h.order = append(h.order, p.ID)
	}
	h.wans = next
	h.lastMap = "" // force map refresh
	h.lastNets = ""
	ids := map[string]bool{}
	for id := range next {
		ids[id] = true
	}
	for id := range h.held {
		if st := next[id]; st == nil || !st.plan.Enabled {
			delete(h.held, id) // removed or switched off: nothing to hold
		}
	}
	h.mu.Unlock()
	h.a.quality.keep(ids)
	h.reconcileRules()
	select {
	case h.kick <- struct{}{}:
	default:
	}
}

// location is the router's time zone, loaded once per change; h.mu is held.
func (h *Health) location(name string) *time.Location {
	if h.loc == nil || h.locName != name {
		loc, err := time.LoadLocation(name)
		if err != nil {
			loc = time.UTC
		}
		h.loc, h.locName = loc, name
	}
	return h.loc
}

// HealthySet returns WAN ids currently considered up (nil before the
// first probe, which means "all").
func (h *Health) HealthySet() map[string]bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.wans) == 0 {
		return nil
	}
	m := map[string]bool{}
	for id, st := range h.wans {
		if st.up && st.plan.Enabled {
			m[id] = true
		}
	}
	if h.cfg != nil && gen.HasWGPolicyRoutes(h.cfg) && (!h.wgKnown || h.wgUp) {
		m[config.WGID] = true
	}
	return m
}

func (h *Health) Run() {
	lastSave := time.Now()
	if !h.a.sys.DryRun() {
		_ = h.a.quality.load()
		h.mu.Lock()
		ids := map[string]bool{}
		for id := range h.wans {
			ids[id] = true
		}
		h.mu.Unlock()
		if len(ids) > 0 {
			h.a.quality.keep(ids)
		}
	}
	for {
		if !h.a.sys.DryRun() && time.Since(lastSave) >= 5*time.Minute {
			_ = h.a.quality.save()
			lastSave = time.Now()
		}
		h.mu.Lock()
		interval := 5 * time.Second
		if h.cfg != nil {
			interval = time.Duration(h.cfg.MultiWAN.IntervalSec) * time.Second
		}
		h.mu.Unlock()
		h.tick()
		select {
		case <-time.After(interval):
		case <-h.kick:
		}
	}
}

func (h *Health) tick() {
	// Reconfigure replaces each WAN's plan under h.mu while probes run, so
	// the probes work on a copy taken here and never read st.plan.
	type job struct {
		st   *wanState
		plan gen.WANPlan
		held bool
	}
	h.mu.Lock()
	if h.cfg == nil {
		h.mu.Unlock()
		return
	}
	failCount := h.cfg.MultiWAN.FailCount
	interval := time.Duration(h.cfg.MultiWAN.IntervalSec) * time.Second
	loc := h.location(h.cfg.System.Timezone)
	var jobs []job
	for _, id := range h.order {
		st := h.wans[id]
		jobs = append(jobs, job{st, st.plan, h.held[id]})
	}
	h.mu.Unlock()

	var wg sync.WaitGroup
	type result struct {
		ok      bool
		latency float64
		hasIP   bool
	}
	results := make([]result, len(jobs))
	for i, j := range jobs {
		if !j.plan.Enabled || j.held {
			continue
		}
		wg.Add(1)
		go func(i int, st *wanState, plan gen.WANPlan) {
			defer wg.Done()
			h.ensureLink(st, plan)
			ip := ifaceIPv4(plan.IfName)
			if h.a.sys.DryRun() {
				results[i] = result{ok: true, latency: 4 + rand.Float64()*3, hasIP: true}
				return
			}
			if ip == "" {
				results[i] = result{ok: false, hasIP: false}
				return
			}
			ok, lat := probe(plan, h.a.sys)
			results[i] = result{ok: ok, latency: lat, hasIP: true}
		}(i, j.st, j.plan)
	}
	wg.Wait()

	changed := false
	h.mu.Lock()
	for i, j := range jobs {
		st := j.st
		if !j.plan.Enabled || h.wans[j.plan.ID] != st {
			continue // disabled, or removed by a Reconfigure meanwhile
		}
		if j.held || h.held[j.plan.ID] {
			// Down by hand: no probes, no outage in the line quality,
			// no warning.
			if st.up {
				st.up, st.since, changed = false, time.Now(), true
			}
			st.known = true
			continue
		}
		r := results[i]
		st.window = append(st.window, r.ok)
		if len(st.window) > 20 {
			st.window = st.window[1:]
		}
		st.record(r.ok, r.latency)
		lost := 0
		for _, ok := range st.window {
			if !ok {
				lost++
			}
		}
		st.loss = float64(lost) * 100 / float64(len(st.window))
		if r.ok {
			st.latency = r.latency
			st.fails, st.oks = 0, st.oks+1
		} else {
			st.oks, st.fails = 0, st.fails+1
		}
		wasUp := st.up
		if st.known { // the first probe only finds out whether the line is up
			h.a.quality.record(j.plan.ID, wasUp, r.ok, r.latency, interval, time.Now(), loc)
		}
		switch {
		case !r.hasIP:
			st.up = false
		case st.fails >= failCount:
			st.up = false
		case r.ok && (!st.up && st.oks >= 2 || !st.known):
			st.up = true
		}
		if !st.known {
			st.known = true
			st.since = time.Now()
			if !st.up {
				changed = true
			}
			continue
		}
		if wasUp != st.up {
			st.since = time.Now()
			changed = true
			if st.up {
				h.a.events.Add(LevelSuccess, "%s is up (%s)", st.name, ifaceIPv4(j.plan.IfName))
			} else {
				h.a.events.Add(LevelWarn, "%s is down; traffic moved to remaining lines", st.name)
			}
		}
	}
	refresh := changed || h.lastMap == ""
	wgActive := h.cfg != nil && gen.HasWGPolicyRoutes(h.cfg)
	h.mu.Unlock()
	if wgActive {
		up := h.a.sys.DryRun() || (ifindex(config.WGIfName) > 0 && ifaceIPv4(config.WGIfName) != "")
		h.mu.Lock()
		if !h.wgKnown || h.wgUp != up {
			h.wgKnown = true
			h.wgUp = up
			refresh = true
		}
		h.mu.Unlock()
	}
	if refresh {
		h.updatePick()
		h.reconcileRules()
	}
	h.updateWANNets()
}

// updateWANNets keeps the firewall's sets of the networks the WANs are
// attached to in step with their addresses (DHCP and PPPoE change them).
// Sources from those networks pass the private-source check.
func (h *Health) updateWANNets() {
	h.mu.Lock()
	cfg := h.cfg
	h.mu.Unlock()
	if cfg == nil || h.a.sys.DryRun() {
		return
	}
	v4, v6 := wanNets(cfg)
	key := strings.Join(v4, ",") + "|" + strings.Join(v6, ",")
	h.mu.Lock()
	if key == h.lastNets {
		h.mu.Unlock()
		return
	}
	h.lastNets = key
	h.mu.Unlock()
	tx := "flush set inet gatenova wan_nets4\nflush set inet gatenova wan_nets6\n"
	if len(v4) > 0 {
		tx += "add element inet gatenova wan_nets4 { " + strings.Join(v4, ", ") + " }\n"
	}
	if len(v6) > 0 {
		tx += "add element inet gatenova wan_nets6 { " + strings.Join(v6, ", ") + " }\n"
	}
	if _, err := h.a.sys.RunStdin(tx, "nft", "-f", "-"); err != nil {
		slog.Error("update wan_nets", "err", err)
		h.mu.Lock()
		h.lastNets = "" // try again next time
		h.mu.Unlock()
	}
}

// wanNets lists the networks the enabled WANs have addresses in (IPv6
// link-local aside), without duplicates or networks inside others, as
// interval sets need.
func wanNets(cfg *config.Config) (v4, v6 []string) {
	var ps []netip.Prefix
	for _, w := range cfg.EnabledWANs() {
		ifc, err := net.InterfaceByName(w.IfName())
		if err != nil {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			p, err := netip.ParsePrefix(ipn.String())
			if err != nil || p.Addr().IsLinkLocalUnicast() || p.Addr().IsLoopback() {
				continue
			}
			ps = append(ps, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked())
		}
	}
	for _, p := range mergePrefixes(ps) {
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	return v4, v6
}

// mergePrefixes drops duplicates and prefixes inside another one, sorted.
func mergePrefixes(ps []netip.Prefix) []netip.Prefix {
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Bits() != ps[j].Bits() {
			return ps[i].Bits() < ps[j].Bits()
		}
		return ps[i].Addr().Less(ps[j].Addr())
	})
	var out []netip.Prefix
	for _, p := range ps {
		inside := false
		for _, o := range out {
			if o.Addr().Is4() == p.Addr().Is4() && o.Bits() <= p.Bits() && o.Contains(p.Addr()) {
				inside = true
				break
			}
		}
		if !inside {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// ensureLink handles per-session setup that cannot be expressed in static
// files: PPP routes, PPP QoS and RPS on the PPPoE NIC. It runs every tick
// and only acts when the PPP interface was (re)created. plan is the copy
// the caller took under h.mu; st's fields are read and written under h.mu.
func (h *Health) ensureLink(st *wanState, plan gen.WANPlan) {
	if plan.Type != config.WANPPPoE || h.a.sys.DryRun() {
		return
	}
	idx := ifindex(plan.IfName)
	h.mu.Lock()
	if idx == 0 || idx == st.ifindex {
		if idx == 0 {
			st.ifindex = 0
		}
		h.mu.Unlock()
		return
	}
	st.ifindex = idx
	dns := slices.Clone(st.pppDNS)
	name, out := st.name, h.out
	h.mu.Unlock()
	sys := h.a.sys
	if _, err := sys.Run("ip", "-4", "route", "replace", "default", "dev", plan.IfName, "table", strconv.Itoa(plan.Table)); err != nil {
		h.mu.Lock()
		if st.ifindex == idx {
			st.ifindex = 0
		}
		h.mu.Unlock()
		return
	}
	if len(dns) > 0 {
		args := append([]string{"dns", plan.IfName}, dns...)
		_, _ = sys.Run("resolvectl", args...)
	}
	setRPS(plan.Lower)
	if out != nil {
		for _, q := range out.QoS {
			if q.IfName == plan.IfName {
				if err := applyCake(sys, q); err != nil {
					slog.Warn("qos on ppp", "err", err)
					h.a.events.Add(LevelWarn, "Traffic shaping could not be set up on %s: %v", name, err)
				}
			}
		}
	}
	h.a.events.Add(LevelInfo, "%s PPPoE session established", name)
}

// PPPUp is called from the pppd ip-up hook with the DNS servers the ISP
// handed out.
func (h *Health) PPPUp(wanID string, dns []string) {
	h.mu.Lock()
	st := h.wans[wanID]
	var plan gen.WANPlan
	if st != nil {
		st.pppDNS = dns
		st.ifindex = 0 // force ensureLink to run
		plan = st.plan
	}
	h.mu.Unlock()
	if st != nil {
		h.ensureLink(st, plan)
		select {
		case h.kick <- struct{}{}:
		default:
		}
	}
}

// updatePick rewrites the nft balance map in place, without touching the
// rest of the ruleset or existing connections.
func (h *Health) updatePick() {
	h.pickMu.Lock()
	defer h.pickMu.Unlock()
	h.mu.Lock()
	cfg := h.cfg
	h.mu.Unlock()
	if cfg == nil {
		return
	}
	healthy := h.HealthySet()
	el := gen.BalanceElements(cfg, healthy)
	pbr := ""
	hasPBR := gen.HasPolicyRoutes(cfg)
	if hasPBR {
		pbr = gen.PolicyWANMap(cfg, healthy)
	}
	key := el + "|" + pbr
	h.mu.Lock()
	if key == h.lastMap {
		h.mu.Unlock()
		return
	}
	h.lastMap = key
	h.mu.Unlock()
	tx := "flush map inet gatenova wan_pick\n"
	if el != "" {
		tx += "add element inet gatenova wan_pick { " + el + " }\n"
	}
	if hasPBR {
		tx += "flush map inet gatenova wan_up\n"
		if pbr != "" {
			tx += "add element inet gatenova wan_up { " + pbr + " }\n"
		}
	}
	if _, err := h.a.sys.RunStdin(tx, "nft", "-f", "-"); err != nil {
		slog.Error("update wan_pick", "err", err)
		h.mu.Lock()
		h.lastMap = ""
		h.mu.Unlock()
	}
}

// reconcileRules keeps the IPv4 policy-routing rules in place:
//
//	50     lookup main suppress_prefixlength 0   (connected routes win)
//	100+n  fwmark n lookup 100+n                  (per-WAN tables)
//	40000  lookup <active WAN table>              (router's own traffic)
func (h *Health) reconcileRules() {
	// Health checks, PPP hooks and applies all call this; interleaved runs
	// would leave the kernel with rules the bookkeeping does not know.
	h.ruleMu.Lock()
	defer h.ruleMu.Unlock()
	h.mu.Lock()
	want := map[int]string{gen.RulePrioMain: "lookup main suppress_prefixlength 0"}
	var best *wanState
	for _, id := range h.order {
		st := h.wans[id]
		if !st.plan.Enabled {
			continue
		}
		want[gen.RulePrioMark+st.plan.Index] = fmt.Sprintf("fwmark 0x%x/0xff lookup %d", st.plan.Mark, st.plan.Table)
		if st.up && (best == nil || st.plan.Priority < best.plan.Priority) {
			best = st
		}
	}
	if best == nil {
		for _, id := range h.order {
			if st := h.wans[id]; st.plan.Enabled && (best == nil || st.plan.Priority < best.plan.Priority) {
				best = st
			}
		}
	}
	if best != nil {
		want[gen.RulePrioLast] = fmt.Sprintf("lookup %d", best.plan.Table)
	}
	wgPBR := h.cfg != nil && gen.HasWGPolicyRoutes(h.cfg)
	if wgPBR {
		want[gen.WGPolicyRulePrio] = fmt.Sprintf("fwmark 0x%x/0xff lookup %d", gen.WGPolicyMark, gen.WGPolicyTable)
	}
	have := h.rules
	h.mu.Unlock()

	sys := h.a.sys
	var routeErr error
	if wgPBR && !sys.DryRun() && ifindex(config.WGIfName) > 0 {
		_, routeErr = sys.Run("ip", "-4", "route", "replace", "default", "dev", config.WGIfName, "table", strconv.Itoa(gen.WGPolicyTable))
	}
	prios := map[int]bool{}
	for p := range want {
		prios[p] = true
	}
	for p := range have {
		prios[p] = true
	}
	var list []int
	for p := range prios {
		list = append(list, p)
	}
	sort.Ints(list)
	next := map[int]string{}
	for _, p := range list {
		w, h0 := want[p], have[p]
		if w == h0 {
			if w != "" {
				next[p] = w
			}
			continue
		}
		// Clear the priority completely (also rules left by an earlier
		// run), so a single rule ever sits at it and the order of equal
		// priorities never decides where traffic goes.
		for i := 0; i < 8; i++ {
			if _, err := sys.Run("ip", "-4", "rule", "del", "priority", strconv.Itoa(p)); err != nil {
				break
			}
		}
		if w != "" {
			args := append([]string{"-4", "rule", "add", "priority", strconv.Itoa(p)}, strings.Fields(w)...)
			if _, err := sys.Run("ip", args...); err != nil {
				slog.Warn("ip rule add", "err", err)
				continue
			}
			next[p] = w
		}
	}
	h.mu.Lock()
	h.ruleWarning = routeErr != nil || len(next) != len(want)
	h.rules = next
	h.mu.Unlock()
	// The router's own traffic now leaves by another WAN: connections the
	// encrypted DNS forwarder opened on the old one would only time out.
	if was := have[gen.RulePrioLast]; was != "" && was != next[gen.RulePrioLast] {
		go h.a.resetDNSProxy()
	}
}

// FlushRules removes any rules at GateNova priorities left from a
// previous run, so reconcile starts from a known state.
func (h *Health) FlushRules() {
	for _, p := range []int{gen.RulePrioMain, gen.WGPolicyRulePrio, gen.RulePrioLast} {
		for i := 0; i < 8; i++ {
			if _, err := h.a.sys.Run("ip", "-4", "rule", "del", "priority", strconv.Itoa(p)); err != nil {
				break
			}
		}
	}
	for n := 1; n <= 8; n++ {
		for i := 0; i < 4; i++ {
			if _, err := h.a.sys.Run("ip", "-4", "rule", "del", "priority", strconv.Itoa(gen.RulePrioMark+n)); err != nil {
				break
			}
		}
	}
}

func (h *Health) Status(rates map[string][2]float64) []WANStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	healthy := 0
	activeID := ""
	var bestPrio int
	for _, id := range h.order {
		st := h.wans[id]
		if st.plan.Enabled && st.up {
			healthy++
			if activeID == "" || st.plan.Priority < bestPrio {
				activeID, bestPrio = id, st.plan.Priority
			}
		}
	}
	balance := h.cfg != nil && h.cfg.MultiWAN.Mode == config.MWBalance
	var out []WANStatus
	for _, id := range h.order {
		st := h.wans[id]
		ws := WANStatus{
			ID: id, Name: st.name, Type: string(st.plan.Type), IfName: st.plan.IfName,
			Enabled: st.plan.Enabled, LatencyMs: round1(st.latency), LossPct: round1(st.loss),
			History: slices.Clone(st.history), JitterMs: round1(jitter(st.history)),
			Priority: st.plan.Priority, Weight: st.plan.Weight, IPv6: []string{},
		}
		switch {
		case !st.plan.Enabled:
			ws.State = "disabled"
		case h.held[id]:
			ws.State = "down"
		case !st.known:
			ws.State = "connecting"
		case st.up:
			ws.State = "up"
		default:
			ws.State = "down"
		}
		if st.known {
			t := st.since
			ws.Since = &t
		}
		ws.Active = st.plan.Enabled && st.up && (balance || id == activeID)
		ws.Disconnected = st.plan.Enabled && h.held[id]
		ws.IPv4 = ifaceIPv4(st.plan.IfName)
		ws.IPv6 = ifaceIPv6Global(st.plan.IfName)
		if h.a.sys.DryRun() && st.plan.Enabled {
			ws.IPv4 = []string{"203.0.113.45", "100.64.12.34", "198.51.100.7", "192.0.2.10"}[(st.plan.Index-1)%4]
		}
		if r, ok := rates[st.plan.IfName]; ok {
			ws.RxBps, ws.TxBps = r[0], r[1]
		}
		out = append(out, ws)
	}
	return out
}

var reRTT = regexp.MustCompile(`= [\d.]+/([\d.]+)/`)

// probe pings each monitor host through the WAN (socket mark selects the
// WAN's routing table). Any answer counts as healthy.
func probe(p gen.WANPlan, sys System) (bool, float64) {
	for _, host := range p.Monitor {
		out, err := sys.Run("ping", "-n", "-q", "-c", "1", "-W", "1", "-m", strconv.Itoa(int(p.Mark)), "-I", p.IfName, host)
		if err != nil {
			continue
		}
		if m := reRTT.FindStringSubmatch(out); m != nil {
			v, _ := strconv.ParseFloat(m[1], 64)
			return true, v
		}
		return true, 0
	}
	return false, 0
}

func ifaceIPv4(name string) string {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return ""
	}
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
			return ipn.IP.String()
		}
	}
	return ""
}

func ifaceIPv6Global(name string) []string {
	out := []string{}
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return out
	}
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() == nil && ipn.IP.IsGlobalUnicast() {
			out = append(out, ipn.String())
		}
	}
	return out
}

func ifindex(name string) int {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0
	}
	return ifc.Index
}

// setRPS spreads receive processing of a PPPoE NIC across all CPUs. Most
// NICs cannot hash PPPoE frames into multiple queues, so without this one
// core does all the work.
func setRPS(dev string) {
	n := numCPU()
	if n <= 1 {
		return
	}
	mask := formatCPUMask(n)
	queues, _ := os.ReadDir("/sys/class/net/" + dev + "/queues")
	for _, q := range queues {
		if strings.HasPrefix(q.Name(), "rx-") {
			_ = writeProc("/sys/class/net/"+dev+"/queues/"+q.Name()+"/rps_cpus", mask)
		}
	}
}

// formatCPUMask encodes n CPUs (0..n-1) as Linux bitmap_parse comma-separated
// 32-bit hex groups, supporting machines with more than 32 cores.
func formatCPUMask(n int) string {
	words := (n + 31) / 32
	parts := make([]string, words)
	for w := 0; w < words; w++ {
		bits := n - w*32
		if bits > 32 {
			bits = 32
		}
		var v uint32
		if bits == 32 {
			v = 0xffffffff
		} else {
			v = (uint32(1) << uint(bits)) - 1
		}
		// High word first.
		if w == words-1 {
			parts[words-1-w] = strconv.FormatUint(uint64(v), 16)
		} else {
			parts[words-1-w] = fmt.Sprintf("%08x", v)
		}
	}
	return strings.Join(parts, ",")
}

func round1(v float64) float64 { return float64(int(v*10+0.5)) / 10 }
