package agent

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

const (
	ctOut  = "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.50 dst=1.1.1.1 sport=51000 dport=443 packets=10 bytes=1200 src=1.1.1.1 dst=203.0.113.2 sport=443 dport=51000 packets=12 bytes=90000 [ASSURED] mark=1 use=1 id=101"
	ctIn   = "ipv4     2 tcp      6 431999 ESTABLISHED src=198.51.100.7 dst=203.0.113.2 sport=40000 dport=8443 packets=5 bytes=500 src=192.168.1.10 dst=198.51.100.7 sport=443 dport=40000 packets=9 bytes=20000 [ASSURED] mark=0 use=1 id=102"
	ctLAN  = "ipv4     2 udp      17 29 src=192.168.1.50 dst=192.168.1.1 sport=5353 dport=53 packets=1 bytes=70 src=192.168.1.1 dst=192.168.1.50 sport=53 dport=5353 packets=1 bytes=120 mark=0 use=1 id=103"
	ctGone = "[DESTROY] ipv4     2 tcp      6 src=192.168.1.50 dst=1.1.1.1 sport=51000 dport=443 packets=20 bytes=2200 src=1.1.1.1 dst=203.0.113.2 sport=443 dport=51000 packets=30 bytes=150000 [ASSURED] id=101"
)

func lanOnly(a netip.Addr) bool { return netip.MustParsePrefix("192.168.1.0/24").Contains(a) }

func TestParseConntrack(t *testing.T) {
	e, ok := parseConntrack(ctOut)
	if !ok || e.ID != 101 || e.OrigSrc != netip.MustParseAddr("192.168.1.50") || e.ReplySrc != netip.MustParseAddr("1.1.1.1") || e.OrigBytes != 1200 || e.ReplyBytes != 90000 {
		t.Fatalf("parsed %+v", e)
	}
	if e, ok := parseConntrack(ctGone); !ok || e.OrigBytes != 2200 || e.ID != 101 {
		t.Fatalf("destroy line %+v", e)
	}
	if _, ok := parseConntrack("conntrack v1.4.8 (conntrack-tools): 3 flow entries have been shown."); ok {
		t.Error("summary line parsed")
	}
}

// Outbound and port-forwarded connections count for the LAN device;
// traffic that stays inside the network does not. Counters only grow by
// the difference since the last look, including the final one when a
// connection ends.
func TestUsageAccounting(t *testing.T) {
	u := newUsage(filepath.Join(t.TempDir(), "usage.json"))
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	var list []ctEntry
	for _, l := range []string{ctOut, ctIn, ctLAN} {
		e, _ := parseConntrack(l)
		list = append(list, e)
	}
	u.poll(list, lanOnly, t0, time.UTC)
	if got := u.today["192.168.1.50"]; got.RX != 90000 || got.TX != 1200 {
		t.Errorf("outbound: %+v", got)
	}
	if got := u.today["192.168.1.10"]; got.RX != 500 || got.TX != 20000 {
		t.Errorf("port forward: %+v", got)
	}
	if _, ok := u.today["192.168.1.1"]; ok {
		t.Error("traffic to the router counted")
	}
	gone, _ := parseConntrack(ctGone)
	u.destroyed(gone, lanOnly)
	if got := u.today["192.168.1.50"]; got.RX != 150000 || got.TX != 2200 {
		t.Errorf("after close: %+v", got)
	}
	u.destroyed(gone, lanOnly) // a repeated event adds nothing
	in, _ := parseConntrack(ctIn)
	u.poll([]ctEntry{in}, lanOnly, t0.Add(10*time.Second), time.UTC)
	if got := u.today["192.168.1.50"]; got.RX != 150000 {
		t.Errorf("double count: %+v", got)
	}
	if got := u.today["192.168.1.10"]; got.RX != 500 {
		t.Errorf("unchanged connection counted again: %+v", got)
	}
	// Rates come from the difference between two looks (bits per second).
	e := in
	e.OrigBytes, e.ReplyBytes = 500+1000, 20000+50000
	u.poll([]ctEntry{e}, lanOnly, t0.Add(20*time.Second), time.UTC)
	if r := u.rate["192.168.1.10"]; r[0] != 800 || r[1] != 40000 {
		t.Errorf("rate %v (bits per second down, up)", r)
	}
}

func TestUsageNewDayAndSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	u := newUsage(path)
	day1 := time.Date(2026, 12, 12, 23, 59, 0, 0, time.UTC)
	e, _ := parseConntrack(ctOut)
	u.poll([]ctEntry{e}, lanOnly, day1, time.UTC)
	macs := map[string]string{"192.168.1.50": "aa:bb:cc:00:00:50"}
	u.rollover(day1.Add(2*time.Minute), time.UTC, macs)
	if len(u.today) != 0 || len(u.days) != 1 || u.days[0].Date != "2026-12-12" || u.days[0].By["aa:bb:cc:00:00:50"].RX != 90000 {
		t.Fatalf("after midnight: today %v days %+v", u.today, u.days)
	}
	if err := u.save(); err != nil {
		t.Fatal(err)
	}
	v := newUsage(path)
	if err := v.load(); err != nil || len(v.days) != 1 || v.Month("aa:bb:cc:00:00:50", "192.168.1.50").RX != 90000 {
		t.Fatalf("reload: %v %+v", err, v.days)
	}
	for i := range 40 {
		v.rollover(day1.Add(time.Duration(i+1)*24*time.Hour+2*time.Minute), time.UTC, macs)
	}
	if len(v.days) > 30 {
		t.Errorf("kept %d days", len(v.days))
	}
}

func TestDevicesCarryUsage(t *testing.T) {
	a, _ := newDry(t)
	devs := a.DevicesWithUsage()
	if len(devs) == 0 {
		t.Fatal("no demo devices")
	}
	busy := 0
	for _, d := range devs {
		if d.Today.RX > 0 && d.Month.RX >= d.Today.RX {
			busy++
		}
	}
	if busy == 0 {
		t.Errorf("demo devices show no usage: %+v", devs[0])
	}
}
