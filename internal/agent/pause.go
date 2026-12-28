package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

// Pausing a device's internet: its MAC address goes into the paused_macs
// set, which stops its new connections to the internet (local ones carry
// on), and its open internet connections are closed. A pause is not part
// of the configuration: it takes effect at once, needs no apply, and ends
// by itself. The kernel drops the set element when the time is up; the
// agent keeps the list on disk so a pause outlives a restart or a
// ruleset reload.

const PausePath = "/var/lib/gatenova/paused.json"

// MaxPause is the longest timed pause.
const MaxPause = 7 * 24 * time.Hour

type pauseEntry struct {
	MAC   string `json:"mac"`
	Until int64  `json:"until,omitempty"` // unix seconds; 0 until resumed
	Name  string `json:"name,omitempty"`  // what the device was called, for the event log
}

type pauses struct {
	loadFailed bool
	mu         sync.Mutex
	path       string
	list       map[string]pauseEntry // by lower-case MAC
	timers     map[string]*time.Timer
}

func newPauses(path string) *pauses {
	return &pauses{path: path, list: map[string]pauseEntry{}, timers: map[string]*time.Timer{}}
}

// PauseRequest is what the web interface asks for: a number of minutes,
// "morning" for the next 07:00 in GateNova's time zone, or neither for
// until resumed.
type PauseRequest struct {
	MAC     string `json:"mac"`
	Minutes int    `json:"minutes,omitempty"`
	Until   string `json:"until,omitempty"`
}

func pauseMAC(s string) (string, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(hw) != 6 {
		return "", errors.New("enter the device's MAC address")
	}
	return hw.String(), nil
}

// pauseEnd is when a requested pause ends, zero for until resumed.
func pauseEnd(req PauseRequest, now time.Time, loc *time.Location) (time.Time, error) {
	switch {
	case req.Until == "morning":
		t := now.In(loc)
		m := time.Date(t.Year(), t.Month(), t.Day(), 7, 0, 0, 0, loc)
		if !m.After(t) {
			m = time.Date(t.Year(), t.Month(), t.Day()+1, 7, 0, 0, 0, loc)
		}
		return m, nil
	case req.Until != "":
		return time.Time{}, fmt.Errorf("unknown end %q", req.Until)
	case req.Minutes < 0 || time.Duration(req.Minutes)*time.Minute > MaxPause:
		return time.Time{}, fmt.Errorf("a pause lasts at most %d days", int(MaxPause.Hours()/24))
	case req.Minutes > 0:
		return now.Add(time.Duration(req.Minutes) * time.Minute), nil
	}
	return time.Time{}, nil
}

// PauseDevice stops a device's internet now, until the end asked for.
func (a *Agent) PauseDevice(req PauseRequest, who string) error {
	mac, err := pauseMAC(req.MAC)
	if err != nil {
		return err
	}
	a.mu.Lock()
	cfg := a.running
	a.mu.Unlock()
	loc := scheduleLocation(cfg)
	end, err := pauseEnd(req, time.Now(), loc)
	if err != nil {
		return err
	}
	e := pauseEntry{MAC: mac, Name: a.deviceName(cfg, mac)}
	if !end.IsZero() {
		e.Until = end.Unix()
	}
	a.pause.mu.Lock()
	prev, had := a.pause.list[mac]
	a.pause.list[mac] = e
	if err := a.writePausesLocked(time.Now()); err != nil {
		if had {
			a.pause.list[mac] = prev
		} else {
			delete(a.pause.list, mac)
		}
		a.pause.mu.Unlock()
		return fmt.Errorf("could not pause the device: %w", err)
	}
	a.armPauseLocked(e)
	_ = a.savePausesLocked()
	a.pause.mu.Unlock()

	by := ""
	if who != "" {
		by = " by " + who
	}
	if end.IsZero() {
		a.events.Add(LevelInfo, "Internet paused for %s until resumed%s", e.Name, by)
	} else {
		a.events.Add(LevelInfo, "Internet paused for %s until %s%s", e.Name, end.In(loc).Format("Mon 15:04"), by)
	}
	if n := a.closeInternetOf(cfg, mac); n > 0 {
		a.events.Add(LevelInfo, "Closed %d internet connection(s) of %s", n, e.Name)
	}
	return nil
}

// ResumeDevice gives a paused device its internet back.
func (a *Agent) ResumeDevice(macIn, who string) error {
	mac, err := pauseMAC(macIn)
	if err != nil {
		return err
	}
	a.pause.mu.Lock()
	e, ok := a.pause.list[mac]
	if !ok {
		a.pause.mu.Unlock()
		return nil
	}
	delete(a.pause.list, mac)
	if err := a.writePausesLocked(time.Now()); err != nil {
		a.pause.list[mac] = e
		a.pause.mu.Unlock()
		return fmt.Errorf("could not resume the device: %w", err)
	}
	if t := a.pause.timers[mac]; t != nil {
		t.Stop()
		delete(a.pause.timers, mac)
	}
	_ = a.savePausesLocked()
	a.pause.mu.Unlock()
	if who != "" {
		a.events.Add(LevelInfo, "Internet resumed for %s by %s", e.Name, who)
	} else {
		a.events.Add(LevelInfo, "Internet resumed for %s", e.Name)
	}
	return nil
}

// Paused tells whether a device is paused and until when (0: until resumed).
func (a *Agent) Paused(mac string) (until int64, paused bool) {
	a.pause.mu.Lock()
	defer a.pause.mu.Unlock()
	e, ok := a.pause.list[strings.ToLower(mac)]
	if !ok || e.Until != 0 && e.Until <= time.Now().Unix() {
		return 0, false
	}
	return e.Until, true
}

// armPauseLocked ends a timed pause when its time comes. The kernel has
// already dropped the device from the set by then; this updates the list.
func (a *Agent) armPauseLocked(e pauseEntry) {
	if t := a.pause.timers[e.MAC]; t != nil {
		t.Stop()
		delete(a.pause.timers, e.MAC)
	}
	if e.Until == 0 {
		return
	}
	until := e.Until
	a.pause.timers[e.MAC] = time.AfterFunc(time.Until(time.Unix(until, 0)), func() {
		a.pause.mu.Lock()
		cur, ok := a.pause.list[e.MAC]
		if !ok || cur.Until != until {
			a.pause.mu.Unlock()
			return // resumed, or paused again with another end
		}
		delete(a.pause.list, e.MAC)
		delete(a.pause.timers, e.MAC)
		_ = a.savePausesLocked()
		a.pause.mu.Unlock()
		a.events.Add(LevelInfo, "Internet pause for %s ended", cur.Name)
	})
}

// writePausesLocked puts the list into the kernel in one transaction, each
// timed pause with the time it has left; a.pause.mu is held. Expired ones
// are left out.
func (a *Agent) writePausesLocked(now time.Time) error {
	var elems []string
	for _, e := range a.pause.list {
		switch left := e.Until - now.Unix(); {
		case e.Until == 0:
			elems = append(elems, e.MAC)
		case left > 0:
			elems = append(elems, e.MAC+" timeout "+strconv.FormatInt(left, 10)+"s")
		}
	}
	sort.Strings(elems)
	tx := "flush set inet gatenova paused_macs\n"
	if len(elems) > 0 {
		tx += "add element inet gatenova paused_macs { " + strings.Join(elems, ", ") + " }\n"
	}
	_, err := a.sys.RunStdin(tx, "nft", "-f", "-")
	if err == nil {
		a.pause.loadFailed = false
	}
	return err
}

// pausesLoaded fills the set again after a ruleset load emptied it.
func (a *Agent) pausesLoaded() {
	a.pause.mu.Lock()
	a.pause.loadFailed = false
	defer a.pause.mu.Unlock()
	if len(a.pause.list) > 0 {
		if err := a.writePausesLocked(time.Now()); err != nil {
			a.pause.loadFailed = true
			a.events.Add(LevelError, "Paused devices could not be restored after the firewall reload: %v", err)
		}
	}
}

// loadPauses reads the list kept on disk, at start, and arms what is left.
func (a *Agent) loadPauses() {
	if a.sys.DryRun() {
		return
	}
	b, err := os.ReadFile(a.pause.path)
	if err != nil {
		return
	}
	var list []pauseEntry
	if json.Unmarshal(b, &list) != nil {
		return
	}
	now := time.Now().Unix()
	a.pause.mu.Lock()
	defer a.pause.mu.Unlock()
	for _, e := range list {
		if mac, err := pauseMAC(e.MAC); err == nil && (e.Until == 0 || e.Until > now) {
			e.MAC = mac
			a.pause.list[mac] = e
			a.armPauseLocked(e)
		}
	}
	if len(a.pause.list) > 0 {
		_ = a.writePausesLocked(time.Now())
	}
}

func (a *Agent) savePausesLocked() error {
	if a.sys.DryRun() {
		return nil
	}
	list := make([]pauseEntry, 0, len(a.pause.list))
	for _, e := range a.pause.list {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].MAC < list[j].MAC })
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return atomicWrite(a.pause.path, b, 0o600)
}

// deviceName is what the device list calls a device, for the event log.
func (a *Agent) deviceName(cfg *config.Config, mac string) string {
	for _, d := range Devices(a.sys, cfg) {
		if strings.EqualFold(d.MAC, mac) {
			if d.Hostname != "" {
				return d.Hostname
			}
			if d.IP != "" {
				return d.IP
			}
		}
	}
	return mac
}

// closeInternetOf closes the device's open connections to the internet:
// those it started, from any of its addresses, to anything that is not a
// local network or GateNova itself.
func (a *Agent) closeInternetOf(cfg *config.Config, mac string) int {
	if a.sys.DryRun() {
		return 0
	}
	mine := map[netip.Addr]bool{}
	for _, n := range a.Neighbors() {
		if strings.EqualFold(n.MAC, mac) {
			if x, err := netip.ParseAddr(n.IP); err == nil {
				mine[x.Unmap()] = true
			}
		}
	}
	if len(mine) == 0 {
		return 0
	}
	live := a.matchLive(cfg)
	closed := 0
	for _, f := range a.conntrackFlows() {
		if !mine[f.src] || localDestination(cfg, live, f.dst) {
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
	return closed
}

// localDestination says whether x is a LAN, the WireGuard network or a site
// behind it, or GateNova itself: not the internet.
func localDestination(cfg *config.Config, live *gen.MatchLive, x netip.Addr) bool {
	for _, s := range live.SelfAddrs {
		if s.Unmap() == x {
			return true
		}
	}
	for i := range cfg.LANs {
		if p, err := netip.ParsePrefix(cfg.LANs[i].Address); err == nil && p.Masked().Contains(x) {
			return true
		}
		for _, p := range live.LANNets6[cfg.LANs[i].ID] {
			if p.Contains(x) {
				return true
			}
		}
	}
	if wg := &cfg.WireGuard; wg.Enabled {
		if wg.Prefix().Masked().Contains(x) {
			return true
		}
		for _, peer := range wg.Peers {
			for _, n := range peer.Networks {
				if p, err := netip.ParsePrefix(n); err == nil && p.Contains(x) {
					return true
				}
			}
		}
	}
	return x.IsLinkLocalUnicast() || x.IsMulticast() || x.IsLoopback()
}
