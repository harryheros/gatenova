package agent

import (
	"bufio"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
)

// Per-device traffic comes from conntrack byte counters (net.netfilter.
// nf_conntrack_acct, and the flowtable's counter flag so offloaded flows
// count too). Only traffic to and from the internet is counted.

const UsagePath = "/var/lib/gatenova/usage.json"

type UsageCounter struct {
	RX uint64 `json:"rx"` // downloaded by the device
	TX uint64 `json:"tx"` // uploaded by the device
}

type usageDay struct {
	Date string                  `json:"date"`
	By   map[string]UsageCounter `json:"by"` // MAC, or IP when unknown
}

// usageHour is one closed hour, keyed like usageDay; T is when it began.
type usageHour struct {
	T  int64                   `json:"t"`
	By map[string]UsageCounter `json:"by"`
}

// historyHours and historyDays are how far back a device's history goes.
const (
	historyHours = 24
	historyDays  = 30
)

type ctEntry struct {
	ID                    uint64
	OrigSrc, ReplySrc     netip.Addr
	OrigBytes, ReplyBytes uint64
}

type Usage struct {
	mu        sync.Mutex
	path      string
	prev      map[uint64]ctEntry
	today     map[string]UsageCounter // by IP
	rate      map[string][2]float64   // by IP: bits per second down, up
	day       string
	days      []usageDay              // newest last, at most historyDays
	hourStart int64                   // unix start of the current hour, in local time
	hour      map[string]UsageCounter // the current hour, by IP
	hours     []usageHour             // newest last, the last historyHours
	lastPoll  time.Time
	lastPrune time.Time
	goneIDs   map[uint64]time.Time
	// blocked is what the firewall dropped today, added up from samples of
	// its drop counters (blockedSeen is the last one this process took).
	blocked     uint64
	blockedSeen uint64
	sampled     bool
	// blockedHours splits today's drops by local hour; blockedHour is the
	// hour now.
	blockedHours [24]uint64
	blockedHour  int
}

func newUsage(path string) *Usage {
	return &Usage{path: path, prev: map[uint64]ctEntry{}, today: map[string]UsageCounter{}, hour: map[string]UsageCounter{}, rate: map[string][2]float64{}, goneIDs: map[uint64]time.Time{}}
}

// parseConntrack reads one line of `conntrack -L -o extended,id` or of
// `conntrack -E -o extended,id`.
func parseConntrack(line string) (ctEntry, bool) {
	var e ctEntry
	srcs, bytes := 0, 0
	for _, f := range strings.Fields(line) {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		switch k {
		case "src":
			if a, err := netip.ParseAddr(v); err == nil {
				if srcs == 0 {
					e.OrigSrc = a
				} else {
					e.ReplySrc = a
				}
			}
			srcs++
		case "bytes":
			n, _ := strconv.ParseUint(v, 10, 64)
			if bytes == 0 {
				e.OrigBytes = n
			} else {
				e.ReplyBytes = n
			}
			bytes++
		case "id":
			e.ID, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	return e, e.ID != 0 && srcs == 2 && bytes == 2
}

// device says which LAN address a connection belongs to and how its
// directions map to download and upload.
func device(e ctEntry, local func(netip.Addr) bool) (ip string, rxOrig bool, ok bool) {
	o, r := local(e.OrigSrc), local(e.ReplySrc)
	switch {
	case o && !r: // the device started it
		return e.OrigSrc.String(), false, true
	case !o && r: // a port forward to the device
		return e.ReplySrc.String(), true, true
	}
	return "", false, false
}

func (u *Usage) addLocked(ip string, rxOrig bool, dOrig, dReply uint64) {
	rx, tx := dReply, dOrig
	if rxOrig {
		rx, tx = dOrig, dReply
	}
	c := u.today[ip]
	u.today[ip] = UsageCounter{c.RX + rx, c.TX + tx}
	h := u.hour[ip]
	u.hour[ip] = UsageCounter{h.RX + rx, h.TX + tx}
}

func delta(cur, prev uint64) uint64 {
	if cur < prev {
		return cur
	}
	return cur - prev
}

// poll takes the live connection list; each connection adds what it moved
// since the last look.
func (u *Usage) poll(list []ctEntry, local func(netip.Addr) bool, now time.Time, loc *time.Location) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.rolloverLocked(now, loc, nil)
	moved := map[string][2]uint64{}
	seen := make(map[uint64]ctEntry, len(list))
	for _, e := range list {
		if e.ID != 0 && u.seenGone(e.ID) {
			continue
		}
		ip, rxOrig, ok := device(e, local)
		if !ok {
			continue
		}
		p := u.prev[e.ID]
		dO, dR := delta(e.OrigBytes, p.OrigBytes), delta(e.ReplyBytes, p.ReplyBytes)
		u.addLocked(ip, rxOrig, dO, dR)
		m := moved[ip]
		if rxOrig {
			m[0], m[1] = m[0]+dO, m[1]+dR
		} else {
			m[0], m[1] = m[0]+dR, m[1]+dO
		}
		moved[ip] = m
		seen[e.ID] = e
	}
	u.prev = seen
	if !u.lastPoll.IsZero() {
		secs := now.Sub(u.lastPoll).Seconds()
		u.rate = map[string][2]float64{}
		if secs > 0 {
			for ip, m := range moved {
				u.rate[ip] = [2]float64{float64(m[0]) * 8 / secs, float64(m[1]) * 8 / secs}
			}
		}
	}
	u.lastPoll = now
}

// destroyed adds the last bytes of a connection that just ended.
func (u *Usage) destroyed(e ctEntry, local func(netip.Addr) bool) {
	ip, rxOrig, ok := device(e, local)
	if !ok {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	p, known := u.prev[e.ID]
	if !known && e.ID != 0 && u.seenGone(e.ID) {
		return
	}
	u.addLocked(ip, rxOrig, delta(e.OrigBytes, p.OrigBytes), delta(e.ReplyBytes, p.ReplyBytes))
	delete(u.prev, e.ID)
	u.gone(e.ID)
}

// seenGone and gone keep a short memory of ended connections, so a
// repeated event adds nothing; u.mu is held.
func (u *Usage) seenGone(id uint64) bool {
	_, ok := u.goneIDs[id]
	return ok
}

func (u *Usage) gone(id uint64) {
	now := time.Now()
	u.goneIDs[id] = now
	if len(u.goneIDs) > 4096 && now.Sub(u.lastPrune) >= 30*time.Second {
		u.lastPrune = now
		for k, t := range u.goneIDs {
			if now.Sub(t) > time.Minute {
				delete(u.goneIDs, k)
			}
		}
	}
}

// rollover closes the hour, and the day at local midnight. macs maps IP to
// MAC so the history follows devices whose address changes.
func (u *Usage) rollover(now time.Time, loc *time.Location, macs map[string]string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.rolloverLocked(now, loc, macs)
}

func (u *Usage) rolloverLocked(now time.Time, loc *time.Location, macs map[string]string) {
	u.hourRolloverLocked(hourStart(now, loc), macs)
	u.blockedHour = now.In(loc).Hour()
	d := now.In(loc).Format("2006-01-02")
	if u.day == "" {
		u.day = d
		return
	}
	if d == u.day {
		return
	}
	if by := byMAC(u.today, macs); len(by) > 0 {
		u.days = append(u.days, usageDay{Date: u.day, By: by})
	}
	if len(u.days) > historyDays {
		u.days = u.days[len(u.days)-historyDays:]
	}
	u.today = map[string]UsageCounter{}
	u.blocked = 0
	u.blockedHours = [24]uint64{}
	u.day = d
}

// countBlocked adds what the firewall's drop counters gained since the last
// sample. The counters start again from zero whenever the rules are
// reloaded, so a smaller value is all new.
func (u *Usage) countBlocked(n uint64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var add uint64
	switch {
	case !u.sampled:
		u.sampled = true
	case n >= u.blockedSeen:
		add = n - u.blockedSeen
	default:
		add = n
	}
	u.blocked += add
	u.blockedHours[u.blockedHour] += add
	u.blockedSeen = n
}

// BlockedHours is today's drops by local hour, from midnight to the
// current hour, which is the last.
func (u *Usage) BlockedHours() []uint64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]uint64(nil), u.blockedHours[:u.blockedHour+1]...)
}

// BlockedToday is the number of packets the firewall dropped since local
// midnight.
func (u *Usage) BlockedToday() uint64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.blocked
}

func (u *Usage) hourRolloverLocked(h int64, macs map[string]string) {
	if u.hourStart == 0 {
		u.hourStart = h
		return
	}
	if h == u.hourStart {
		return
	}
	if by := byMAC(u.hour, macs); len(by) > 0 {
		u.hours = append(u.hours, usageHour{T: u.hourStart, By: by})
	}
	// Keep the hours that the last day's chart shows: after downtime
	// there are gaps rather than empty entries.
	keep := u.hours[:0]
	for _, x := range u.hours {
		if x.T > h-historyHours*3600 {
			keep = append(keep, x)
		}
	}
	u.hours = keep
	u.hour = map[string]UsageCounter{}
	u.hourStart = h
}

// hourStart is the unix time the local hour began: hours follow the
// router's clock also where it is offset by half an hour from UTC.
func hourStart(now time.Time, loc *time.Location) int64 {
	// From the instant, not rebuilt from the local date and hour: when
	// daylight saving time ends, the repeated hour happens twice and is two
	// hours here, not one.
	t := now.In(loc)
	return t.Unix() - int64(t.Minute()*60+t.Second())
}

// byMAC re-keys counters by IP to the device's MAC where known.
func byMAC(byIP map[string]UsageCounter, macs map[string]string) map[string]UsageCounter {
	by := map[string]UsageCounter{}
	for ip, c := range byIP {
		k := ip
		if m := macs[ip]; m != "" {
			k = m
		}
		x := by[k]
		by[k] = UsageCounter{x.RX + c.RX, x.TX + c.TX}
	}
	return by
}

// Today and Rate are by IP; Week and Month sum the last 7 and 30 days,
// today included, by MAC (or IP).
func (u *Usage) Today(ip string) UsageCounter {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.today[ip]
}

func (u *Usage) Rate(ip string) [2]float64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.rate[ip]
}

func (u *Usage) Week(mac, ip string) UsageCounter  { return u.since(mac, ip, 7) }
func (u *Usage) Month(mac, ip string) UsageCounter { return u.since(mac, ip, historyDays) }

// since sums today and the closed days of the last n days.
func (u *Usage) since(mac, ip string, n int) UsageCounter {
	u.mu.Lock()
	defer u.mu.Unlock()
	t := u.today[ip]
	from := ""
	if d, err := time.Parse("2006-01-02", u.day); err == nil {
		from = d.AddDate(0, 0, -(n - 1)).Format("2006-01-02")
	}
	for _, d := range u.days {
		if d.Date < from {
			continue
		}
		c := pick(d.By, mac, ip)
		t.RX, t.TX = t.RX+c.RX, t.TX+c.TX
	}
	return t
}

// pick is a device's counter in a closed hour or day: by MAC, else by IP.
func pick(by map[string]UsageCounter, mac, ip string) UsageCounter {
	for _, k := range []string{mac, ip} {
		if c, ok := by[k]; ok && k != "" {
			return c
		}
	}
	return UsageCounter{}
}

// UsagePoint is one bar of a device's history: an hour, or a day (Date).
type UsagePoint struct {
	T    int64  `json:"t"` // unix start
	Date string `json:"date,omitempty"`
	RX   uint64 `json:"rx"`
	TX   uint64 `json:"tx"`
}

// UsageHistory is a device's internet traffic for the last 24 hours and
// the last 30 days, oldest first, the current hour and day last.
type UsageHistory struct {
	Hours []UsagePoint `json:"hours"`
	Days  []UsagePoint `json:"days"`
}

func (u *Usage) History(mac, ip string, now time.Time, loc *time.Location) UsageHistory {
	u.mu.Lock()
	defer u.mu.Unlock()
	var h UsageHistory
	cur := hourStart(now, loc)
	for i := historyHours - 1; i >= 0; i-- {
		p := UsagePoint{T: cur - int64(i)*3600}
		var c UsageCounter
		if p.T == u.hourStart { // the open hour, until the next rollover
			c = u.hour[ip]
		} else {
			for _, x := range u.hours {
				if x.T == p.T {
					c = pick(x.By, mac, ip)
				}
			}
		}
		p.RX, p.TX = c.RX, c.TX
		h.Hours = append(h.Hours, p)
	}
	t := now.In(loc)
	today := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
	for i := historyDays - 1; i >= 0; i-- {
		d := today.AddDate(0, 0, -i)
		p := UsagePoint{T: d.Unix(), Date: d.Format("2006-01-02")}
		var c UsageCounter
		if p.Date == u.day { // the open day, until the next rollover
			c = u.today[ip]
		} else {
			for _, x := range u.days {
				if x.Date == p.Date {
					c = pick(x.By, mac, ip)
				}
			}
		}
		p.RX, p.TX = c.RX, c.TX
		h.Days = append(h.Days, p)
	}
	return h
}

type usageFile struct {
	Day       string                  `json:"day"`
	Today     map[string]UsageCounter `json:"today"`
	Days      []usageDay              `json:"days"`
	HourStart int64                   `json:"hour_start,omitempty"`
	Hour      map[string]UsageCounter `json:"hour,omitempty"`
	Hours     []usageHour             `json:"hours,omitempty"`
	Blocked   uint64                  `json:"blocked,omitempty"`
	// BlockedHours: today's drops by local hour (1.3.5).
	BlockedHours []uint64 `json:"blocked_hours,omitempty"`
}

func (u *Usage) save() error {
	u.mu.Lock()
	b, _ := json.Marshal(usageFile{Day: u.day, Today: u.today, Days: u.days, HourStart: u.hourStart, Hour: u.hour, Hours: u.hours, Blocked: u.blocked, BlockedHours: u.blockedHours[:]})
	u.mu.Unlock()
	return atomicWrite(u.path, b, 0o600)
}

func (u *Usage) load() error {
	b, err := os.ReadFile(u.path)
	if err != nil {
		return err
	}
	var f usageFile
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.day, u.days, u.blocked = f.Day, f.Days, f.Blocked
	copy(u.blockedHours[:], f.BlockedHours)
	if f.Today != nil {
		u.today = f.Today
	}
	// A file from 1.2 has no hours: they start from now.
	u.hourStart, u.hours = f.HourStart, f.Hours
	if f.Hour != nil {
		u.hour = f.Hour
	}
	return nil
}

// usageLoop polls conntrack every 10 seconds and follows ended
// connections as they go; it saves every 5 minutes.
func (a *Agent) usageLoop() {
	if a.sys.DryRun() {
		return
	}
	_ = a.usage.load()
	go a.usageEvents()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	lastSave := time.Now()
	for now := range t.C {
		a.mu.Lock()
		cfg := a.running
		a.mu.Unlock()
		local := localNets(cfg)
		loc, err := time.LoadLocation(cfg.System.Timezone)
		if err != nil {
			loc = time.UTC
		}
		macs := map[string]string{}
		for _, d := range Devices(a.sys, cfg) {
			macs[d.IP] = d.MAC
		}
		a.usage.rollover(now, loc, macs)
		a.usage.countBlocked(a.stats.Blocked(a.sys))
		out, err := a.sys.Run("conntrack", "-L", "-o", "extended,id")
		if err == nil {
			var list []ctEntry
			for _, l := range strings.Split(out, "\n") {
				if e, ok := parseConntrack(l); ok {
					list = append(list, e)
				}
			}
			a.usage.poll(list, local, now, loc)
		}
		if now.Sub(lastSave) > 5*time.Minute {
			_ = a.usage.save()
			lastSave = now
		}
	}
}

func (a *Agent) usageEvents() {
	for {
		cmd := exec.Command("conntrack", "-E", "-e", "DESTROY", "-o", "extended,id")
		out, err := cmd.StdoutPipe()
		if err == nil && cmd.Start() == nil {
			sc := bufio.NewScanner(out)
			for sc.Scan() {
				if e, ok := parseConntrack(sc.Text()); ok {
					a.mu.Lock()
					cfg := a.running
					a.mu.Unlock()
					a.usage.destroyed(e, localNets(cfg))
				}
			}
			_ = cmd.Wait()
		}
		time.Sleep(5 * time.Second)
	}
}

// localNets reports the router's own networks: LANs, the WireGuard tunnel
// and the sites behind it.
func localNets(cfg *config.Config) func(netip.Addr) bool {
	var nets []netip.Prefix
	for i := range cfg.LANs {
		if p, err := netip.ParsePrefix(cfg.LANs[i].Address); err == nil {
			nets = append(nets, p.Masked())
		}
	}
	if cfg.WireGuard.Enabled {
		nets = append(nets, cfg.WireGuard.Prefix().Masked())
		for _, pr := range cfg.WireGuard.Peers {
			if !pr.Enabled {
				continue
			}
			for _, n := range pr.Networks {
				if p, err := netip.ParsePrefix(n); err == nil {
					nets = append(nets, p)
				}
			}
		}
	}
	return func(a netip.Addr) bool {
		for _, n := range nets {
			if n.Contains(a.Unmap()) {
				return true
			}
		}
		return false
	}
}

// DeviceUsage is one device's history, in the router's time zone.
func (a *Agent) DeviceUsage(mac, ip string) UsageHistory {
	a.mu.Lock()
	cfg := a.running
	a.mu.Unlock()
	loc, err := time.LoadLocation(cfg.System.Timezone)
	if err != nil {
		loc = time.UTC
	}
	now := time.Now()
	if !a.sys.DryRun() {
		return a.usage.History(mac, ip, now, loc)
	}
	// Plausible numbers for development: busy evenings, quiet nights,
	// stable per device.
	seed := uint64(0)
	for _, c := range mac + ip {
		seed = seed*31 + uint64(c)
	}
	h := newUsage("").History(mac, ip, now, loc)
	for i := range h.Hours {
		hr := time.Unix(h.Hours[i].T, 0).In(loc).Hour()
		w := uint64(1 + (hr+int(seed%5))%24/3)
		if hr < 7 {
			w = 1
		}
		h.Hours[i].RX = w * w * (seed%7 + 2) << 20
		h.Hours[i].TX = h.Hours[i].RX / 9
	}
	for i := range h.Days {
		w := uint64(3 + (i*7+int(seed%11))%9)
		h.Days[i].RX = w * (seed%13 + 4) << 24
		h.Days[i].TX = h.Days[i].RX / 11
	}
	return h
}

// DevicesWithUsage is the device list with each one's internet traffic.
func (a *Agent) DevicesWithUsage() []Device {
	a.mu.Lock()
	cfg := a.running
	a.mu.Unlock()
	devs := Devices(a.sys, cfg)
	for i := range devs {
		d := &devs[i]
		d.PausedUntil, d.Paused = a.Paused(d.MAC)
		d.FirstSeen = a.FirstSeen(d.MAC)
		if a.sys.DryRun() {
			// Plausible numbers for development, stable per device.
			n := uint64(len(d.Hostname)*7+i*13) % 23
			if d.Online && n > 3 {
				d.RxBps, d.TxBps = float64(n*n)*41e3, float64(n)*9e3
			}
			d.Today = UsageCounter{RX: n * n * 37 << 20, TX: n * 9 << 20}
			d.Week = UsageCounter{RX: d.Today.RX * 6, TX: d.Today.TX * 5}
			d.Month = UsageCounter{RX: d.Today.RX * 24, TX: d.Today.TX * 21}
			continue
		}
		r := a.usage.Rate(d.IP)
		d.RxBps, d.TxBps = r[0], r[1]
		if d.RxBps+d.TxBps > 0 && d.State == DeviceIdle {
			d.State = DeviceActive // it is moving traffic right now
		}
		d.Today = a.usage.Today(d.IP)
		d.Week = a.usage.Week(d.MAC, d.IP)
		d.Month = a.usage.Month(d.MAC, d.IP)
	}
	return devs
}
