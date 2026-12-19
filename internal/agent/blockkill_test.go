package agent

import (
	"strings"
	"testing"

	"gatenova/internal/config"
)

func closedEvents(a *Agent) int {
	n := 0
	for _, e := range a.events.List(100) {
		if strings.HasPrefix(e.Text, "Closed ") {
			n++
		}
	}
	return n
}

// TestCloseNewlyBlocked: only rules and quarantines the change adds close
// connections, and only once the change is applied.
func TestCloseNewlyBlocked(t *testing.T) {
	a, _ := newFaulty(t)
	prev := a.State().Running.Clone()
	next := prev.Clone()
	next.Firewall.Rules = append([]config.Rule{{ID: "r-blk", Interface: next.WANs[0].ID, Enabled: true, Action: config.ActBlock,
		Family: "ipv4", Protocol: "any", Source: "203.0.113.9", Destination: "any"}}, next.Firewall.Rules...)
	a.closeNewlyBlocked(prev, next)
	if closedEvents(a) != 1 {
		t.Fatal("a new block rule for one address did not close its connections")
	}
	a.closeNewlyBlocked(next, next.Clone())
	if closedEvents(a) != 1 {
		t.Fatal("an unchanged block rule closed connections again")
	}
	pass := prev.Clone()
	pass.Firewall.Rules = append([]config.Rule{{ID: "r-ok", Interface: pass.WANs[0].ID, Enabled: true, Action: config.ActPass,
		Family: "ipv4", Protocol: "any", Source: "203.0.113.10", Destination: "any"}}, pass.Firewall.Rules...)
	a.closeNewlyBlocked(prev, pass)
	if closedEvents(a) != 1 {
		t.Fatal("a pass rule closed connections")
	}
}
