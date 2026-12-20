package gen

import (
	"strings"
	"testing"
	"time"
)

// A scheduled rule sits behind a set the agent fills while it applies;
// rules without a schedule are untouched.
func TestScheduledRuleRendering(t *testing.T) {
	c := loadFull(t)
	sets := ScheduleSets(c)
	if len(sets) != 2 || sets[0] != (ScheduleSet{"kids-night", "sched_0", "br-lan"}) || sets[1] != (ScheduleSet{"wan-ssh-day", "sched_1", "eth1"}) {
		t.Fatalf("sets %+v", sets)
	}
	nft := RenderNft(c, nil)
	for _, want := range []string{
		"set sched_0 {\n\t\ttype ifname\n\t}",
		`iifname @sched_0 meta nfproto ipv4 ip saddr 192.168.1.60 log prefix "gn:kids-night " level info counter drop comment "rule:kids-night"`,
		`iifname @sched_1 meta nfproto ipv4 fib daddr type local meta l4proto tcp th dport 2222 counter accept comment "rule:wan-ssh-day"`,
		`counter accept comment "rule:lan-any"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	if strings.Contains(nft, "@sched_0 meta nfproto ipv4 ip saddr 192.168.1.0/24") {
		t.Error("an unscheduled rule got a schedule set")
	}
	// Disabled, a scheduled rule has no set.
	c.FindRule("kids-night").Enabled = false
	if s := ScheduleSets(c); len(s) != 1 || s[0].Set != "sched_0" || s[0].RuleID != "wan-ssh-day" {
		t.Errorf("after disabling: %+v", s)
	}
}

// The rule tester and the agent see scheduled rules as the firewall does.
func TestRuleMatchFollowsSchedules(t *testing.T) {
	c := loadFull(t)
	req := MatchRequest{Interface: "lan", Protocol: "tcp", Source: "192.168.1.60", Destination: "198.51.100.10", DestPort: 443}
	ask := func(live *MatchLive) string {
		r, err := TestRuleMatchLive(c, live, req)
		if err != nil {
			t.Fatal(err)
		}
		return r.RuleID
	}
	mon := func(hm string) time.Time {
		h, _ := time.Parse("15:04", hm)
		return time.Date(2026, 3, 2, h.Hour(), h.Minute(), 0, 0, time.UTC)
	}
	if got := ask(&MatchLive{Now: mon("22:00")}); got != "kids-night" {
		t.Errorf("Monday 22:00: matched %q, want the night rule", got)
	}
	if got := ask(&MatchLive{Now: mon("12:00")}); got != "lan-any" {
		t.Errorf("Monday noon: matched %q, want lan-any", got)
	}
	// What the firewall holds wins over the clock.
	if got := ask(&MatchLive{Now: mon("12:00"), Scheduled: map[string]bool{"kids-night": true}}); got != "kids-night" {
		t.Errorf("held on at noon: matched %q", got)
	}
	if got := ask(nil); got != "kids-night" {
		t.Errorf("without a time: matched %q, want every rule considered", got)
	}
}

// Paused devices: a set the kernel times out, checked only for new
// connections (after established ones are let through), towards a WAN.
func TestPausedDevicesRendering(t *testing.T) {
	nft := RenderNft(loadFull(t), nil)
	if !strings.Contains(nft, "set paused_macs {\n\t\ttype ether_addr\n\t\tflags timeout\n\t}") {
		t.Error("no paused_macs set with timeouts")
	}
	fwd := nft[strings.Index(nft, "chain forward {"):]
	est := strings.Index(fwd, "ct state vmap { established : accept")
	rule := strings.Index(fwd, `iifname @lan_ifs ether saddr @paused_macs oifname @wan_ifs counter drop comment "paused"`)
	if est < 0 || rule < est {
		t.Errorf("paused rule at %d, established at %d", rule, est)
	}
}
