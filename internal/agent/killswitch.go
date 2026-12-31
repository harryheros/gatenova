package agent

import (
	"net/netip"
	"reflect"
	"strconv"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

// strayPossible says whether a change from prev to next can leave open
// connections on a line that a policy route without a fallback does not
// allow them.
func strayPossible(prev, next *config.Config) bool {
	if prev == nil {
		return false
	}
	for i := range next.PolicyRoutes {
		if pr := &next.PolicyRoutes[i]; pr.Enabled && pr.Fallback == config.PolicyFallbackDrop {
			return !reflect.DeepEqual(prev.PolicyRoutes, next.PolicyRoutes) ||
				!reflect.DeepEqual(prev.Firewall.Aliases, next.Firewall.Aliases) ||
				!reflect.DeepEqual(prev.WANs, next.WANs) ||
				!reflect.DeepEqual(prev.LANs, next.LANs) ||
				!reflect.DeepEqual(prev.WireGuard, next.WireGuard)
		}
	}
	return false
}

// closeStray ends the connections that a policy route without a fallback
// covers but that began on another line. Devices open them again, on the
// right one. It runs after the rules are loaded and goes by the settings in
// force by then, so it does no harm when a later change has overtaken it.
func (a *Agent) closeStray() {
	if a.sys.DryRun() {
		return
	}
	a.mu.Lock()
	cfg := a.running.Clone()
	a.mu.Unlock()
	live := a.matchLive(cfg)
	closed := 0
	for _, f := range a.conntrackFlows() {
		if !onLAN(cfg, f.src) || localDestination(cfg, live, f.dst) ||
			!gen.PolicyStray(cfg, f.proto, f.src, f.dst, f.dport, f.mark) {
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
	if closed > 0 {
		a.events.Add(LevelInfo, "Closed %d open connection(s) that now have to use another line", closed)
	}
}

// onLAN reports whether an IPv4 address belongs to a local network. Policy
// routes are for IPv4.
func onLAN(c *config.Config, x netip.Addr) bool {
	for i := range c.LANs {
		if p, err := netip.ParsePrefix(c.LANs[i].Address); err == nil && p.Masked().Contains(x) {
			return true
		}
	}
	return false
}
