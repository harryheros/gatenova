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
	days      []usageDay // newest last, at most 30
	lastPoll  time.Time
	lastPrune time.Time
	goneIDs   map[uint64]time.Time
}

func newUsage(path string) *Usage {
	return &Usage{path: path, prev: map[uint64]ctEntry{}, today: map[string]UsageCounter{}, rate: map[string][2]float64{}, goneIDs: map[uint64]time.Time{}}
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
	c := u.today[ip]
	if rxOrig {
		c.RX, c.TX = c.RX+dOrig, c.TX+dReply
	} else {
		c.RX, c.TX = c.RX+dReply, c.TX+dOrig
	}
	u.today[ip] = c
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

// rollover closes the day at local midnight. macs maps IP to MAC so the
// history follows devices whose address changes.
func (u *Usage) rollover(now time.Time, loc *time.Location, macs map[string]string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.rolloverLocked(now, loc, macs)
}

func (u *Usage) rolloverLocked(now time.Time, loc *time.Location, macs map[string]string) {
	d := now.In(loc).Format("2006-01-02")
	if u.day == "" {
		u.day = d
		return
	}
	if d == u.day {
		return
	}
	by := map[string]UsageCounter{}
	for ip, c := range u.today {
		k := ip
		if m := macs[ip]; m != "" {
			k = m
		}
		x := by[k]
		by[k] = UsageCounter{x.RX + c.RX, x.TX + c.TX}
	}
	if len(by) > 0 {
		u.days = append(u.days, usageDay{Date: u.day, By: by})
	}
	if len(u.days) > 30 {
		u.days = u.days[len(u.days)-30:]
	}
	u.today = map[string]UsageCounter{}
	u.day = d
}

// Today and Rate are by IP; Month sums the last 30 days by MAC (or IP)
// plus today.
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

func (u *Usage) Month(mac, ip string) UsageCounter {
	u.mu.Lock()
	defer u.mu.Unlock()
	t := u.today[ip]
	for _, d := range u.days {
		for _, k := range []string{mac, ip} {
			if c, ok := d.By[k]; ok && k != "" {
				t.RX, t.TX = t.RX+c.RX, t.TX+c.TX
				break
			}
		}
	}
	return t
}

type usageFile struct {
	Day   string                  `json:"day"`
	Today map[string]UsageCounter `json:"today"`
	Days  []usageDay              `json:"days"`
}

func (u *Usage) save() error {
	u.mu.Lock()
	b, _ := json.Marshal(usageFile{Day: u.day, Today: u.today, Days: u.days})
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
	u.day, u.days = f.Day, f.Days
	if f.Today != nil {
		u.today = f.Today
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

// DevicesWithUsage is the device list with each one's internet traffic.
func (a *Agent) DevicesWithUsage() []Device {
	a.mu.Lock()
	cfg := a.running
	a.mu.Unlock()
	devs := Devices(a.sys, cfg)
	for i := range devs {
		d := &devs[i]
		if a.sys.DryRun() {
			// Plausible numbers for development, stable per device.
			n := uint64(len(d.Hostname)*7+i*13) % 23
			if d.Online && n > 3 {
				d.RxBps, d.TxBps = float64(n*n)*41e3, float64(n)*9e3
			}
			d.Today = UsageCounter{RX: n * n * 37 << 20, TX: n * 9 << 20}
			d.Month = UsageCounter{RX: d.Today.RX * 24, TX: d.Today.TX * 21}
			continue
		}
		r := a.usage.Rate(d.IP)
		d.RxBps, d.TxBps = r[0], r[1]
		if d.RxBps+d.TxBps > 0 && d.State == DeviceIdle {
			d.State = DeviceActive // it is moving traffic right now
		}
		d.Today = a.usage.Today(d.IP)
		d.Month = a.usage.Month(d.MAC, d.IP)
	}
	return devs
}
