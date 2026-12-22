package agent

import (
	"encoding/json"

	"gatenova/internal/config"
	"net/http/httptest"
	"net/netip"
	"os"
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

// Each hour closes into the history keyed by MAC, like days; the last 24
// hours are kept, and downtime leaves a gap rather than empty hours.
func TestUsageHours(t *testing.T) {
	u := newUsage(filepath.Join(t.TempDir(), "usage.json"))
	macs := map[string]string{"192.168.1.50": "aa:bb:cc:00:00:50"}
	t0 := time.Date(2026, 12, 12, 9, 15, 0, 0, time.UTC)
	e, _ := parseConntrack(ctOut)
	u.rollover(t0, time.UTC, macs)
	u.poll([]ctEntry{e}, lanOnly, t0, time.UTC)
	if got := u.hour["192.168.1.50"]; got.RX != 90000 || got.TX != 1200 {
		t.Fatalf("open hour %+v", got)
	}
	u.rollover(t0.Add(time.Hour), time.UTC, macs)
	if len(u.hours) != 1 || u.hours[0].T != time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC).Unix() || u.hours[0].By["aa:bb:cc:00:00:50"].RX != 90000 || len(u.hour) != 0 {
		t.Fatalf("after the hour: %+v open %v", u.hours, u.hour)
	}
	// Twenty hours later (the agent was off): the 9:00 hour is still in
	// the last 24 hours; thirty hours later it is not.
	u.hour["192.168.1.50"] = UsageCounter{RX: 5}
	u.rollover(t0.Add(21*time.Hour), time.UTC, macs)
	if len(u.hours) != 2 {
		t.Fatalf("after downtime: %+v", u.hours)
	}
	u.rollover(t0.Add(34*time.Hour), time.UTC, macs)
	for _, h := range u.hours {
		if h.T <= t0.Add(34*time.Hour).Unix()-historyHours*3600 {
			t.Errorf("kept an hour older than %d hours: %d", historyHours, h.T)
		}
	}
}

// Week and Month count whole days back from today, today included.
func TestUsageWeekAndMonth(t *testing.T) {
	u := newUsage("")
	u.day = "2026-12-31"
	u.today = map[string]UsageCounter{"192.168.1.50": {RX: 1}}
	for _, d := range []string{"2026-12-01", "2026-12-02", "2026-12-24", "2026-12-25", "2026-12-30"} {
		u.days = append(u.days, usageDay{Date: d, By: map[string]UsageCounter{"aa:bb:cc:00:00:50": {RX: 10}}})
	}
	if w := u.Week("aa:bb:cc:00:00:50", "192.168.1.50"); w.RX != 21 { // 12-25, 12-30 and today
		t.Errorf("week RX %d, want 21", w.RX)
	}
	if m := u.Month("aa:bb:cc:00:00:50", "192.168.1.50"); m.RX != 41 { // 12-02 on, and today; not 12-01
		t.Errorf("month RX %d, want 41", m.RX)
	}
}

// The history has 24 hours and 30 days, oldest first, each in its place;
// missing ones are zero, and the open hour and day come last.
func TestUsageHistory(t *testing.T) {
	ist, err := time.LoadLocation("Asia/Kolkata") // UTC+5:30
	if err != nil {
		t.Skip("no time zone data")
	}
	now := time.Date(2026, 12, 12, 9, 40, 0, 0, ist)
	u := newUsage("")
	macs := map[string]string{"192.168.1.50": "aa:bb:cc:00:00:50"}
	u.rollover(now.Add(-2*time.Hour), ist, macs)
	u.hour["192.168.1.50"] = UsageCounter{RX: 7}
	u.today["192.168.1.50"] = UsageCounter{RX: 7}
	u.rollover(now.Add(-time.Hour), ist, macs) // closes 7:00
	u.rollover(now, ist, macs)                 // 8:00 had nothing
	u.hour["192.168.1.50"] = UsageCounter{RX: 3}
	u.today["192.168.1.50"] = UsageCounter{RX: 10}
	u.days = append(u.days, usageDay{Date: "2026-12-10", By: map[string]UsageCounter{"aa:bb:cc:00:00:50": {RX: 4}}})

	h := u.History("aa:bb:cc:00:00:50", "192.168.1.50", now, ist)
	if len(h.Hours) != historyHours || len(h.Days) != historyDays {
		t.Fatalf("%d hours, %d days", len(h.Hours), len(h.Days))
	}
	last := h.Hours[len(h.Hours)-1]
	if last.T != time.Date(2026, 12, 12, 9, 0, 0, 0, ist).Unix() || last.RX != 3 {
		t.Errorf("current hour %+v", last)
	}
	if p := h.Hours[len(h.Hours)-3]; p.RX != 7 || time.Unix(p.T, 0).In(ist).Hour() != 7 {
		t.Errorf("7:00 %+v", p)
	}
	if p := h.Hours[len(h.Hours)-2]; p.RX != 0 {
		t.Errorf("8:00 should be empty: %+v", p)
	}
	for i := 1; i < len(h.Hours); i++ {
		if h.Hours[i].T-h.Hours[i-1].T != 3600 {
			t.Fatalf("hours not consecutive at %d", i)
		}
	}
	if d := h.Days[len(h.Days)-1]; d.Date != "2026-12-12" || d.RX != 10 {
		t.Errorf("today %+v", d)
	}
	if d := h.Days[len(h.Days)-3]; d.Date != "2026-12-10" || d.RX != 4 {
		t.Errorf("12-10 %+v", d)
	}
	if h.Days[0].Date != "2026-11-13" {
		t.Errorf("30 days start on %s", h.Days[0].Date)
	}
}

// Hours survive a restart; a file written by 1.2 (no hours) still loads.
func TestUsageHoursSaved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	u := newUsage(path)
	t0 := time.Date(2026, 12, 12, 9, 15, 0, 0, time.UTC)
	u.rollover(t0, time.UTC, nil)
	u.hour["192.168.1.50"] = UsageCounter{RX: 5}
	u.rollover(t0.Add(time.Hour), time.UTC, nil)
	u.hour["192.168.1.50"] = UsageCounter{RX: 6}
	if err := u.save(); err != nil {
		t.Fatal(err)
	}
	v := newUsage(path)
	if err := v.load(); err != nil || len(v.hours) != 1 || v.hour["192.168.1.50"].RX != 6 || v.hourStart != u.hourStart {
		t.Fatalf("reload: %v hours %+v open %v", err, v.hours, v.hour)
	}
	old := filepath.Join(t.TempDir(), "usage.json")
	if err := os.WriteFile(old, []byte(`{"day":"2026-12-12","today":{"192.168.1.50":{"rx":1,"tx":2}},"days":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	w := newUsage(old)
	if err := w.load(); err != nil || w.hour == nil || w.today["192.168.1.50"].TX != 2 {
		t.Fatalf("1.2 file: %v %+v", err, w)
	}
	w.addLocked("192.168.1.50", false, 1, 1) // must not write to a nil map
}

// The history endpoint takes a MAC, an IP or both, and refuses anything
// else before looking.
func TestDeviceUsageAPI(t *testing.T) {
	a, _ := newDry(t)
	h := a.Handler()
	for q, want := range map[string]int{
		"mac=AA:BB:CC:00:00:50":            200,
		"ip=192.168.1.50":                  200,
		"mac=aa:bb:cc:00:00:50&ip=fe80::1": 200,
		"":                                 400,
		"mac=nope":                         400,
		"ip=192.168.1.999":                 400,
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/devices/usage?"+q, nil))
		if rec.Code != want {
			t.Errorf("%q: %d, want %d: %s", q, rec.Code, want, rec.Body)
			continue
		}
		if want != 200 {
			continue
		}
		var u UsageHistory
		if err := json.Unmarshal(rec.Body.Bytes(), &u); err != nil || len(u.Hours) != historyHours || len(u.Days) != historyDays {
			t.Errorf("%q: %v %d hours %d days", q, err, len(u.Hours), len(u.Days))
		}
	}
}

// When daylight saving time ends, 01:00 to 02:00 happens twice: two hours,
// each with its own traffic, and the history steps back hour by hour.
func TestUsageHoursAcrossFallBack(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	first := time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC) // 01:30 EDT
	second := first.Add(time.Hour)                         // 01:30 EST
	if a, b := hourStart(first, ny), hourStart(second, ny); b-a != 3600 {
		t.Errorf("the repeated hour is one bucket: %d, %d", a, b)
	}
	// Offsets of half an hour keep local hours too (India, UTC+5:30).
	in, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skip(err)
	}
	now := time.Date(2026, 12, 20, 10, 50, 0, 0, time.UTC) // 16:20 local
	if got := time.Unix(hourStart(now, in), 0).In(in); got.Hour() != 16 || got.Minute() != 0 {
		t.Errorf("Kolkata hour starts at %s", got)
	}
}

// The dashboard counts what the firewall dropped today. Its counters start
// again from zero whenever the rules are reloaded, so it adds up what they
// gain between samples, and starts again at local midnight.
func TestBlockedToday(t *testing.T) {
	loc := time.UTC
	day1 := time.Date(2026, 12, 21, 10, 0, 0, 0, loc)
	u := newUsage(filepath.Join(t.TempDir(), "usage.json"))
	u.rollover(day1, loc, nil)
	for _, n := range []uint64{100, 150, 30, 45} { // reloaded after 150
		u.countBlocked(n)
	}
	if got := u.BlockedToday(); got != 50+30+15 {
		t.Fatalf("blocked today = %d, want 95", got)
	}
	if err := u.save(); err != nil {
		t.Fatal(err)
	}
	v := newUsage(u.path) // the agent restarted
	if err := v.load(); err != nil {
		t.Fatal(err)
	}
	v.rollover(day1.Add(time.Hour), loc, nil)
	v.countBlocked(500) // a new process starts from what it sees
	v.countBlocked(510)
	if got := v.BlockedToday(); got != 105 {
		t.Fatalf("after a restart: %d, want 105", got)
	}
	v.rollover(day1.Add(14*time.Hour), loc, nil) // past midnight
	v.countBlocked(530)
	if got := v.BlockedToday(); got != 20 {
		t.Fatalf("the next day: %d, want 20", got)
	}
}

// The day's drops by local hour, for the chart beside the count: kept
// across a restart, emptied at midnight, and ending with the current hour,
// so the chart knows the time where the firewall is.
func TestBlockedHours(t *testing.T) {
	loc := time.FixedZone("UTC-8", -8*3600)
	day := time.Date(2026, 12, 22, 9, 15, 0, 0, loc)
	u := newUsage(filepath.Join(t.TempDir(), "usage.json"))
	u.rollover(day, loc, nil)
	u.countBlocked(10)
	u.countBlocked(40) // 30 in the 9 o'clock hour
	u.rollover(day.Add(time.Hour), loc, nil)
	u.countBlocked(45) // 5 at 10
	h := u.BlockedHours()
	if len(h) != 11 || h[9] != 30 || h[10] != 5 || h[8] != 0 {
		t.Fatalf("hours %v", h)
	}
	if err := u.save(); err != nil {
		t.Fatal(err)
	}
	v := newUsage(u.path)
	if err := v.load(); err != nil {
		t.Fatal(err)
	}
	v.rollover(day.Add(time.Hour+10*time.Minute), loc, nil)
	if h := v.BlockedHours(); len(h) != 11 || h[9] != 30 || h[10] != 5 {
		t.Fatalf("after a restart: %v", h)
	}
	v.rollover(day.Add(15*time.Hour), loc, nil) // 00:15 the next day
	v.countBlocked(1)
	v.countBlocked(8)
	if h := v.BlockedHours(); len(h) != 1 || h[0] != 7 {
		t.Fatalf("the next day: %v", h)
	}
}

// The dashboard's protection card shows how many ranges the threat feeds
// hold, read from memory and not from the firewall.
func TestStatusThreatRanges(t *testing.T) {
	a := New(liveDry{&Dry{Root: t.TempDir()}}, "test")
	cfg := config.Default([]string{"eth0", "eth1"})
	a.running, a.candidate = cfg, cfg.Clone()
	a.threatFeeds.ipv4, a.threatFeeds.ipv6 = 10, 2
	if got := a.Status().Firewall.ThreatRanges; got != 0 {
		t.Fatalf("feeds off: %d", got)
	}
	cfg.Firewall.ThreatFeeds.Enabled = true
	if got := a.Status().Firewall.ThreatRanges; got != 12 {
		t.Fatalf("feeds on: %d", got)
	}
}
