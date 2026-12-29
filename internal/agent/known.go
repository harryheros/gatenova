package agent

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
)

// New devices: GateNova remembers every device it has seen, by MAC
// address, so "new" means never seen before, not a lease that expired
// overnight. Devices with a fixed address and those on networks whose
// DHCP is relayed count too, since the neighbor table sees them all. A
// phone that switches to a new private (random) address under the same
// name on the same network is the same phone, not news.

const KnownPath = "/var/lib/gatenova/known-devices.json"

// maxKnown bounds the list: private addresses come and go.
const maxKnown = 5000

type knownDevice struct {
	MAC   string `json:"mac"`
	First int64  `json:"first"` // unix seconds
	LAN   string `json:"lan,omitempty"`
	Name  string `json:"name,omitempty"`
}

type knownDevices struct {
	mu     sync.Mutex
	path   string
	loaded bool
	list   map[string]knownDevice
	// quietUntil: right after an install or the update that brought this,
	// devices coming back are already there, not new.
	quietUntil time.Time
}

func newKnownDevices(path string) *knownDevices {
	return &knownDevices{path: path, list: map[string]knownDevice{}}
}

// privateMAC says whether a MAC address is locally administered, as the
// random addresses phones and laptops use for privacy are.
func privateMAC(mac string) bool {
	hw, err := net.ParseMAC(mac)
	return err == nil && len(hw) == 6 && hw[0]&0x02 != 0
}

// FirstSeen is when GateNova first saw a device, 0 if never.
func (a *Agent) FirstSeen(mac string) int64 {
	a.known.mu.Lock()
	defer a.known.mu.Unlock()
	return a.known.list[strings.ToLower(mac)].First
}

// checkNewDevices notes the devices of devs it has not seen before and
// announces them; the first time it runs, everything already there is
// simply remembered.
func (a *Agent) checkNewDevices(cfg *config.Config, devs []Device, now time.Time) {
	if !a.haDHCPActive(cfg) {
		return // the standby of a High Availability pair leaves it to the active node
	}
	k := a.known
	k.mu.Lock()
	if !k.loaded {
		k.loaded = true
		k.quietUntil = now.Add(10 * time.Minute)
		if b, err := os.ReadFile(k.path); err == nil && !a.sys.DryRun() {
			var list []knownDevice
			if json.Unmarshal(b, &list) == nil {
				for _, d := range list {
					k.list[strings.ToLower(d.MAC)] = d
				}
				k.quietUntil = time.Time{}
			}
		}
	}
	first := now.Before(k.quietUntil)
	type news struct {
		d       Device
		renamed string // a known device's name, when this is its new private address
	}
	var found []news
	for _, d := range devs {
		mac := strings.ToLower(d.MAC)
		if _, err := net.ParseMAC(mac); err != nil || mac == "" {
			continue
		}
		if _, ok := k.list[mac]; ok {
			continue
		}
		k.list[mac] = knownDevice{MAC: mac, First: now.Unix(), LAN: d.LAN, Name: d.Hostname}
		if first {
			continue
		}
		n := news{d: d}
		if privateMAC(mac) && d.Hostname != "" {
			for _, o := range k.list {
				if o.MAC != mac && o.LAN == d.LAN && strings.EqualFold(o.Name, d.Hostname) {
					n.renamed = o.Name
					break
				}
			}
		}
		found = append(found, n)
	}
	if len(found) > 0 || first {
		a.saveKnownLocked(now) // also when nothing was new, so the quiet start ends once
	}
	k.mu.Unlock()

	for _, n := range found {
		d := n.d
		lan := d.LAN
		if l := cfg.FindLAN(d.LAN); l != nil {
			lan = l.Name
		}
		name := d.Hostname
		if name == "" {
			name = d.Vendor
		}
		if name == "" {
			name = d.MAC
		}
		if n.renamed != "" {
			a.events.Add(LevelInfo, "%s uses a new private address on %s (%s)", sanitize(name), lan, d.MAC)
			continue
		}
		where := lan
		if d.IP != "" {
			where = fmt.Sprintf("%s as %s", lan, d.IP)
		}
		detail := d.MAC
		if d.Vendor != "" && d.Vendor != name {
			detail = d.Vendor + ", " + d.MAC
		}
		if privateMAC(d.MAC) {
			detail += ", a private address"
		}
		a.events.Add(LevelInfo, "New device on %s: %s (%s)", lan, sanitize(name), detail)
		a.notify.event(cfg, "new_device", "New device on "+lan, fmt.Sprintf("%s (%s) joined %s.", sanitize(name), detail, where), now)
	}
	if len(found) > 0 {
		go a.flushNotify()
	}
}

// saveKnownLocked writes the list, the oldest left out past maxKnown;
// a.known.mu is held.
func (a *Agent) saveKnownLocked(now time.Time) {
	list := make([]knownDevice, 0, len(a.known.list))
	for _, d := range a.known.list {
		list = append(list, d)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].First != list[j].First {
			return list[i].First > list[j].First
		}
		return list[i].MAC < list[j].MAC
	})
	if len(list) > maxKnown {
		for _, d := range list[maxKnown:] {
			delete(a.known.list, d.MAC)
		}
		list = list[:maxKnown]
	}
	if a.sys.DryRun() {
		return
	}
	if b, err := json.Marshal(list); err == nil {
		_ = atomicWrite(a.known.path, b, 0o600)
	}
}

// newDeviceLoop looks for new devices every 30 seconds; a DHCP lease
// (newDeviceKick) makes it look at once.
func (a *Agent) newDeviceLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		a.mu.Lock()
		cfg := a.running
		a.mu.Unlock()
		if cfg != nil && !a.sys.DryRun() {
			devs := Devices(a.sys, cfg)
			a.checkNewDevices(cfg, devs, time.Now())
			a.observeDNSActivity(cfg, devs)
		}
		select {
		case <-t.C:
		case <-a.newDeviceKick:
		}
	}
}
