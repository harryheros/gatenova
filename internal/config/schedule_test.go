package config

import (
	"strings"
	"testing"
	"time"
)

func TestScheduleActiveAt(t *testing.T) {
	// 2026-03-02 is a Monday.
	at := func(day int, hm string) time.Time {
		c, _ := time.Parse("15:04", hm)
		return time.Date(2026, 3, 1+day, c.Hour(), c.Minute(), 0, 0, time.UTC)
	}
	for _, tc := range []struct {
		s    Schedule
		day  int // 1 = Monday ... 7 = Sunday
		hm   string
		want bool
	}{
		{Schedule{Start: "09:00", End: "17:00"}, 1, "08:59", false},
		{Schedule{Start: "09:00", End: "17:00"}, 1, "09:00", true},
		{Schedule{Start: "09:00", End: "17:00"}, 1, "16:59", true},
		{Schedule{Start: "09:00", End: "17:00"}, 1, "17:00", false},
		{Schedule{Days: []string{"sat", "sun"}, Start: "09:00", End: "17:00"}, 1, "12:00", false},
		{Schedule{Days: []string{"sat", "sun"}, Start: "09:00", End: "17:00"}, 7, "12:00", true},
		// Past midnight: Friday night belongs to Friday.
		{Schedule{Days: []string{"fri"}, Start: "22:00", End: "07:00"}, 5, "21:59", false},
		{Schedule{Days: []string{"fri"}, Start: "22:00", End: "07:00"}, 5, "23:30", true},
		{Schedule{Days: []string{"fri"}, Start: "22:00", End: "07:00"}, 6, "06:59", true},
		{Schedule{Days: []string{"fri"}, Start: "22:00", End: "07:00"}, 6, "07:00", false},
		{Schedule{Days: []string{"fri"}, Start: "22:00", End: "07:00"}, 5, "06:00", false}, // Thursday's night
		{Schedule{Days: []string{"sun"}, Start: "22:00", End: "07:00"}, 1, "06:00", true},  // Sunday's night, into Monday
		{Schedule{Days: []string{"mon"}, Start: "00:00", End: "24:00"}, 1, "23:59", true},
		{Schedule{Days: []string{"mon"}, Start: "00:00", End: "24:00"}, 2, "00:00", false},
		{Schedule{Start: "25:00", End: "07:00"}, 1, "12:00", false},
	} {
		if got := tc.s.ActiveAt(at(tc.day, tc.hm)); got != tc.want {
			t.Errorf("%+v on day %d at %s: %v, want %v", tc.s, tc.day, tc.hm, got, tc.want)
		}
	}
	// The local hour counts, daylight saving time included: 22:00 in New
	// York is 03:00 UTC in winter and 02:00 UTC in summer.
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	s := Schedule{Start: "22:00", End: "23:00"}
	for _, utc := range []string{"2026-01-15T03:30:00Z", "2026-07-15T02:30:00Z"} {
		u, _ := time.Parse(time.RFC3339, utc)
		if !s.ActiveAt(u.In(ny)) {
			t.Errorf("%s (22:30 in New York) not active", utc)
		}
	}
	if r := (Rule{}); !r.Active(time.Now()) {
		t.Error("a rule without a schedule is not always active")
	}
}

func TestScheduleValidation(t *testing.T) {
	for _, tc := range []struct {
		s    Schedule
		path string // where the error is, "" when valid
		want string
	}{
		{Schedule{Start: "22:00", End: "07:00"}, "", ""},
		{Schedule{Days: []string{"mon", "fri"}, Start: "00:00", End: "24:00"}, "", ""},
		{Schedule{Start: "7:00", End: "09:00"}, "start", "like 22:00"},
		{Schedule{Start: "24:00", End: "09:00"}, "start", "like 22:00"},
		{Schedule{Start: "09:00", End: "09:60"}, "end", "like 07:00"},
		{Schedule{Start: "09:00", End: " 9:00"}, "end", "like 07:00"},
		{Schedule{Start: "09:00", End: "09:00"}, "end", "must differ"},
		{Schedule{Start: "00:00", End: "24:00"}, "end", "all the time"},
		{Schedule{Days: Weekdays, Start: "00:00", End: "24:00"}, "end", "all the time"},
		{Schedule{Days: []string{"monday"}, Start: "09:00", End: "17:00"}, "days", "Unknown day"},
		{Schedule{Days: []string{"mon", "mon"}, Start: "09:00", End: "17:00"}, "days", "twice"},
	} {
		c := Default([]string{"eth0", "eth1"})
		c.Firewall.Rules = []Rule{{ID: "r1", Interface: "lan", Enabled: true, Action: ActBlock, Family: "any",
			Protocol: "any", Source: "192.168.1.50", Destination: "any", Schedule: &tc.s}}
		errs := fieldErrors(t, c)
		if tc.path == "" {
			if len(errs) > 0 {
				t.Errorf("%+v: %v", tc.s, errs)
			}
			continue
		}
		if got := errs["firewall.rules[0].schedule."+tc.path]; !strings.Contains(got, tc.want) {
			t.Errorf("%+v: errors %v, want %q at %s", tc.s, errs, tc.want, tc.path)
		}
	}
}
