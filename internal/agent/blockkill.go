package agent

import (
	"net/netip"
	"strings"
	"time"

	"gatenova/internal/config"
)

// closeNewlyBlocked ends the connections that a change from prev to next
// newly blocks: those of a single address a new block or reject rule
// names (as "Block IP" in the firewall log adds), and those of newly
// quarantined devices. Rules only stop new connections, so without this
// an open connection would outlive the block. It runs after the new
// ruleset is loaded: closed any earlier, the other side would just
// connect again before the block existed.
func (a *Agent) closeNewlyBlocked(prev, next *config.Config) {
	if prev == nil || next == nil {
		return
	}
	key := func(r *config.Rule) string { return r.Interface + "|" + string(r.Action) + "|" + r.Source }
	had := map[string]bool{}
	for i := range prev.Firewall.Rules {
		if r := &prev.Firewall.Rules[i]; r.Enabled {
			had[key(r)] = true
		}
	}
	// A scheduled rule closes connections when its time comes, not before.
	local := time.Now().In(scheduleLocation(next))
	seen := map[netip.Addr]bool{}
	var addrs []netip.Addr
	add := func(x netip.Addr) {
		if x.IsValid() && !seen[x] {
			seen[x] = true
			addrs = append(addrs, x)
		}
	}
	for i := range next.Firewall.Rules {
		r := &next.Firewall.Rules[i]
		if !r.Enabled || (r.Action != config.ActBlock && r.Action != config.ActReject) || had[key(r)] || !r.Active(local) {
			continue
		}
		if x, err := netip.ParseAddr(r.Source); err == nil {
			add(x.Unmap())
		}
	}
	wasQuarantined := map[string]bool{}
	for _, m := range prev.Firewall.Quarantined {
		wasQuarantined[strings.ToLower(m)] = true
	}
	newly := map[string]bool{}
	for _, m := range next.Firewall.Quarantined {
		if m = strings.ToLower(m); !wasQuarantined[m] {
			newly[m] = true
		}
	}
	if len(newly) > 0 {
		// Every address the device uses, IPv6 ones included.
		for _, n := range a.Neighbors() {
			if newly[strings.ToLower(n.MAC)] {
				if x, err := netip.ParseAddr(n.IP); err == nil {
					add(x.Unmap())
				}
			}
		}
	}
	closed := 0
	for _, x := range addrs {
		n, _ := a.KillState(KillStateRequest{Src: x.String()})
		closed += n
	}
	if closed > 0 {
		a.events.Add(LevelInfo, "Closed %d open connection(s) of newly blocked addresses", closed)
	}
}
