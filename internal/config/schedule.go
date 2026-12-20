package config

import "time"

// Schedule limits a firewall rule to certain times, in GateNova's time
// zone. The rule applies from Start until End on each of Days; an End
// before the Start runs into the next morning, so "Fri 22:00-07:00" lasts
// until Saturday 07:00. No days means every day. Changing a schedule's
// state ends the connections the rule now blocks (see the agent).
type Schedule struct {
	Days  []string `json:"days,omitempty"` // sun, mon, ... sat
	Start string   `json:"start"`          // HH:MM
	End   string   `json:"end"`            // HH:MM, or 24:00 for the end of the day
}

// Weekdays are the day names a schedule uses, in time.Weekday order.
var Weekdays = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// clockMinutes reads HH:MM as minutes after midnight; 24:00 only as an end.
func clockMinutes(s string, end bool) (int, bool) {
	if len(s) != 5 || s[2] != ':' {
		return 0, false
	}
	for _, i := range []int{0, 1, 3, 4} {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	h, m := int(s[0]-'0')*10+int(s[1]-'0'), int(s[3]-'0')*10+int(s[4]-'0')
	if m > 59 || h > 24 || (h == 24 && (m != 0 || !end)) {
		return 0, false
	}
	return h*60 + m, true
}

func (s *Schedule) on(day time.Weekday) bool {
	if len(s.Days) == 0 {
		return true
	}
	for _, d := range s.Days {
		if d == Weekdays[day] {
			return true
		}
	}
	return false
}

// ActiveAt says whether the rule applies at t, which is in GateNova's
// time zone.
func (s *Schedule) ActiveAt(t time.Time) bool {
	start, ok1 := clockMinutes(s.Start, false)
	end, ok2 := clockMinutes(s.End, true)
	if !ok1 || !ok2 || start == end {
		return false
	}
	now := t.Hour()*60 + t.Minute()
	if start < end {
		return s.on(t.Weekday()) && now >= start && now < end
	}
	// Past midnight: from Start on one of Days until End the next morning.
	return (s.on(t.Weekday()) && now >= start) || (s.on((t.Weekday()+6)%7) && now < end)
}

// Active says whether a rule applies at t: always, or within its schedule.
func (r *Rule) Active(t time.Time) bool {
	return r.Schedule == nil || r.Schedule.ActiveAt(t)
}

func (v *validator) validateSchedule(p string, s *Schedule) {
	start, ok1 := clockMinutes(s.Start, false)
	end, ok2 := clockMinutes(s.End, true)
	if !ok1 {
		v.add(p+".start", "Enter a time like 22:00")
	}
	if !ok2 {
		v.add(p+".end", "Enter a time like 07:00")
	}
	seen := map[string]bool{}
	for _, d := range s.Days {
		known := false
		for _, w := range Weekdays {
			known = known || d == w
		}
		switch {
		case !known:
			v.add(p+".days", "Unknown day %q", d)
		case seen[d]:
			v.add(p+".days", "%s is listed twice", d)
		}
		seen[d] = true
	}
	everyDay := len(s.Days) == 0 || len(seen) == len(Weekdays)
	switch {
	case ok1 && ok2 && start == end:
		v.add(p+".end", "Start and end must differ")
	case ok1 && ok2 && start == 0 && end == 24*60 && everyDay:
		v.add(p+".end", "The rule would apply all the time; remove the schedule instead")
	}
}
