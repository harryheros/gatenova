package agent

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

// Scheduled firewall rules. Each one sits behind an nft set that holds the
// rule's interface while the rule applies (see gen.ScheduleSets); this
// loop fills and empties the sets on the minute, in GateNova's time zone,
// so daylight saving time and the day of the week are Go's to work out,
// not the kernel's. The firewall only judges new connections, so when a
// rule starts blocking, or a rule that allowed traffic stops, the
// connections it now decides are closed.

type schedules struct {
	loadFailed bool
	mu         sync.Mutex
	cfg        *config.Config  // the configuration whose ruleset is loaded
	on         map[string]bool // rule ID -> its set holds the interface; known after a load
	kick       chan struct{}
}

func newSchedules() *schedules {
	return &schedules{on: map[string]bool{}, kick: make(chan struct{}, 1)}
}

// schedulesApplied takes the configuration an apply or boot just put in
// place. After a ruleset load every set is empty, so all are filled again
// and nothing counts as a change of schedule.
func (a *Agent) schedulesApplied(cfg *config.Config, loaded bool) {
	a.schedulesAppliedAt(cfg, loaded, time.Now())
}

func (a *Agent) schedulesAppliedAt(cfg *config.Config, loaded bool, now time.Time) {
	a.sched.mu.Lock()
	defer a.sched.mu.Unlock()
	a.sched.cfg = cfg
	if loaded {
		a.sched.on = map[string]bool{}
	}
	a.syncSchedulesLocked(now)
}

func (a *Agent) syncSchedulesAt(now time.Time) {
	a.sched.mu.Lock()
	defer a.sched.mu.Unlock()
	a.syncSchedulesLocked(now)
}

func (a *Agent) scheduleLoop() {
	for {
		a.syncSchedulesAt(time.Now())
		// Just after the next minute begins: schedules are set in minutes.
		next := time.Now().Truncate(time.Minute).Add(time.Minute + 200*time.Millisecond)
		select {
		case <-time.After(time.Until(next)):
		case <-a.sched.kick:
		}
	}
}

// ScheduledRules says, for each enabled scheduled rule, whether it applies
// now, as the firewall holds it.
func (a *Agent) ScheduledRules() map[string]bool {
	a.sched.mu.Lock()
	defer a.sched.mu.Unlock()
	out := map[string]bool{}
	for id, on := range a.sched.on {
		out[id] = on
	}
	return out
}

func scheduleLocation(cfg *config.Config) *time.Location {
	if loc, err := time.LoadLocation(cfg.System.Timezone); err == nil {
		return loc
	}
	return time.UTC
}

// syncSchedulesLocked brings the sets in line with the time; a.sched.mu
// is held.
func (a *Agent) syncSchedulesLocked(now time.Time) {
	cfg := a.sched.cfg
	if cfg == nil {
		return
	}
	local := now.In(scheduleLocation(cfg))
	type change struct {
		rule *config.Rule
		on   bool
	}
	var changes []change
	var tx strings.Builder
	next := map[string]bool{}
	for _, s := range gen.ScheduleSets(cfg) {
		r := cfg.FindRule(s.RuleID)
		if r == nil {
			continue
		}
		want := r.Schedule.ActiveAt(local)
		next[s.RuleID] = want
		have, known := a.sched.on[s.RuleID]
		if known && have == want {
			continue
		}
		fmt.Fprintf(&tx, "flush set inet gatenova %s\n", s.Set)
		if want {
			fmt.Fprintf(&tx, "add element inet gatenova %s { %s }\n", s.Set, strconv.Quote(s.IfName))
		}
		if known {
			changes = append(changes, change{r, want})
		}
	}
	if tx.Len() > 0 {
		if _, err := a.sys.RunStdin(tx.String(), "nft", "-f", "-"); err != nil {
			// Left as the kernel has it; the next minute tries again.
			a.sched.loadFailed = true
			slog.Error("scheduled rules", "err", err)
			return
		}
	}
	a.sched.loadFailed = false
	a.sched.on = next
	for _, ch := range changes {
		name := ch.rule.Description
		if name == "" {
			name = "Rule " + ch.rule.ID
		}
		closed := a.closeScheduled(cfg, ch.rule, ch.on, local)
		switch {
		case ch.on && closed > 0:
			a.events.Add(LevelInfo, "%s started on schedule; closed %d connection(s)", name, closed)
		case ch.on:
			a.events.Add(LevelInfo, "%s started on schedule", name)
		case closed > 0:
			a.events.Add(LevelInfo, "%s ended on schedule; closed %d connection(s)", name, closed)
		default:
			a.events.Add(LevelInfo, "%s ended on schedule", name)
		}
	}
}

// closeScheduled closes the open connections that rule r, having just
// turned on or off, now decides against: those a block or reject rule
// now catches, and those a pass rule let through that nothing else does.
// Connections another rule or policy decides are left alone.
func (a *Agent) closeScheduled(cfg *config.Config, r *config.Rule, on bool, local time.Time) int {
	if (r.Action == config.ActPass) == on || a.sys.DryRun() {
		return 0
	}
	live := a.matchLive(cfg)
	live.Now = local
	live.Scheduled = a.sched.on // as now loaded
	before := *live
	before.Scheduled = map[string]bool{}
	for id, v := range a.sched.on {
		before.Scheduled[id] = v
	}
	before.Scheduled[r.ID] = !on
	closed := 0
	for _, f := range a.conntrackFlows() {
		req, ok := flowRequest(cfg, live, f)
		if !ok || req.Interface != r.Interface {
			continue
		}
		now, err := gen.TestRuleMatchLive(cfg, live, req)
		if err != nil {
			continue
		}
		kill := false
		if on { // a block or reject rule began
			kill = now.RuleID == r.ID && now.Verdict != "pass"
		} else if was, err := gen.TestRuleMatchLive(cfg, &before, req); err == nil { // a pass rule ended
			kill = was.RuleID == r.ID && was.Verdict == "pass" && now.Verdict != "pass"
		}
		if !kill {
			continue
		}
		k := KillStateRequest{Proto: f.proto, Src: f.src.String(), Dst: f.dst.String()}
		if f.proto == "tcp" || f.proto == "udp" {
			k.Sport, k.Dport = strconv.Itoa(f.sport), strconv.Itoa(f.dport)
		}
		if n, err := a.KillState(k); err == nil {
			closed += n
		}
	}
	return closed
}

// ctFlow is a connection as it was opened: who started it, to where, and
// the firewall mark that tells which WAN an inbound one arrived on.
type ctFlow struct {
	proto        string // tcp, udp, icmp or icmpv6; others are skipped
	src, dst     netip.Addr
	sport, dport int
	mark         uint32
}

func (a *Agent) conntrackFlows() []ctFlow {
	var out []ctFlow
	for _, fam := range []string{"ipv4", "ipv6"} {
		list, err := a.sys.Run("conntrack", "-L", "-f", fam, "-o", "extended")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(list, "\n") {
			if f, ok := parseCtFlow(line); ok {
				out = append(out, f)
			}
		}
	}
	return out
}

// parseCtFlow reads one line of conntrack -L -o extended, e.g.
// "ipv4 2 tcp 6 431999 ESTABLISHED src=... dst=... sport=... dport=...
// src=... (reply) ... mark=1 use=1". The first src, dst and ports are the
// original direction.
func parseCtFlow(line string) (ctFlow, bool) {
	fs := strings.Fields(line)
	if len(fs) < 4 {
		return ctFlow{}, false
	}
	f := ctFlow{proto: fs[2]}
	switch f.proto {
	case "tcp", "udp", "icmp", "icmpv6":
	default:
		return ctFlow{}, false
	}
	seen := map[string]bool{}
	for _, x := range fs[3:] {
		k, v, ok := strings.Cut(x, "=")
		if !ok || seen[k] {
			continue
		}
		seen[k] = true
		switch k {
		case "src":
			f.src, _ = netip.ParseAddr(v)
		case "dst":
			f.dst, _ = netip.ParseAddr(v)
		case "sport":
			f.sport, _ = strconv.Atoi(v)
		case "dport":
			f.dport, _ = strconv.Atoi(v)
		case "mark":
			n, _ := strconv.ParseUint(v, 10, 32)
			f.mark = uint32(n)
		}
	}
	if !f.src.IsValid() || !f.dst.IsValid() || (f.proto == "tcp" || f.proto == "udp") && f.dport == 0 {
		return ctFlow{}, false
	}
	f.src, f.dst = f.src.Unmap(), f.dst.Unmap()
	return f, true
}

// flowRequest is the question the rule simulator answers for a flow: the
// interface it came in on (by its source network, or for one from the
// internet by its WAN mark), and what it asked for. GateNova's own
// connections are not any interface's to judge.
func flowRequest(cfg *config.Config, live *gen.MatchLive, f ctFlow) (gen.MatchRequest, bool) {
	for _, s := range live.SelfAddrs {
		if s.Unmap() == f.src {
			return gen.MatchRequest{}, false
		}
	}
	req := gen.MatchRequest{Protocol: f.proto, Source: f.src.String(), Destination: f.dst.String(), DestPort: f.dport}
	if f.proto == "icmpv6" || f.proto == "icmp" {
		req.Protocol, req.DestPort = "icmp", 0
	}
	for i := range cfg.LANs {
		l := &cfg.LANs[i]
		if p, err := netip.ParsePrefix(l.Address); err == nil && p.Masked().Contains(f.src) {
			if p.Addr() == f.src {
				return gen.MatchRequest{}, false
			}
			req.Interface = l.ID
			return req, true
		}
		for _, p := range live.LANNets6[l.ID] {
			if p.Contains(f.src) {
				req.Interface = l.ID
				return req, true
			}
		}
	}
	if wg := &cfg.WireGuard; wg.Enabled {
		if wg.Prefix().Masked().Contains(f.src) {
			req.Interface = config.WGID
			return req, true
		}
		for _, peer := range wg.Peers {
			for _, n := range peer.Networks {
				if p, err := netip.ParsePrefix(n); err == nil && p.Contains(f.src) {
					req.Interface = config.WGID
					return req, true
				}
			}
		}
	}
	if m := int(f.mark & 0xff); m >= 1 && m <= len(cfg.WANs) && cfg.WANs[m-1].Enabled {
		req.Interface = cfg.WANs[m-1].ID
		return req, true
	}
	if w := cfg.EnabledWANs(); len(w) == 1 {
		req.Interface = w[0].ID
		return req, true
	}
	return gen.MatchRequest{}, false
}
