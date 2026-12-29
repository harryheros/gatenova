package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"gatenova/internal/config"
)

// HealthLevel is the state of one check, and of the router as a whole (the
// worst of its checks).
type HealthLevel string

const (
	HealthOK       HealthLevel = "healthy"
	HealthWarning  HealthLevel = "warning"
	HealthCritical HealthLevel = "critical"
)

var healthRank = map[HealthLevel]int{HealthOK: 0, HealthWarning: 1, HealthCritical: 2}

// HealthCheck is one line of the health summary. Page is the UI route that
// explains or fixes it.
type HealthCheck struct {
	ID     string      `json:"id"`
	Level  HealthLevel `json:"level"`
	Title  string      `json:"title"`
	Detail string      `json:"detail,omitempty"`
	Page   string      `json:"page,omitempty"`
}

// HealthSummary is what the dashboard and the sidebar show instead of
// looking at the WANs alone.
type HealthSummary struct {
	Level  HealthLevel   `json:"level"`
	Checks []HealthCheck `json:"checks"`
}

// healthInputs is everything the summary is computed from, gathered
// separately so the rules can be tested without a router.
type healthInputs struct {
	WANs            []WANStatus
	Degraded        *Degraded
	ConfigWarning   string
	RecoveryWarning string
	DNS             *EncryptedInfo
	DNSResolver     *HealthCheck
	FailedUnits     []string
	Conntrack       [2]uint64 // count, max
	Mem             [2]uint64 // available, total
	Storage         *storageInfo
	TempC, TempMax  float64 // hottest sensor and its critical point (0 = unknown)
	HA              *HAStatus
}

type storageInfo struct {
	InMemory    bool // no settings partition: nothing survives a reboot
	Live        bool // running from the installation disc (so in memory by design)
	Free, Total uint64
}

// coreUnits are the services the router cannot do its job without.
var coreUnits = []string{"gatenova-", "systemd-networkd.service", "systemd-resolved.service"}

// supportingUnits are non-core system daemons that still matter to the router.
// Unrelated Debian housekeeping timers (such as dpkg-db-backup, e2scrub,
// fstrim, or systemd-tmpfiles-clean) are ignored so transient OS maintenance
// failures do not raise false "A service has stopped" alerts.
var supportingUnits = []string{"systemd-timesyncd.service", "irqbalance.service", "dbus.service", "systemd-journald.service", "systemd-udevd.service"}

func matchUnit(u string, list []string) bool {
	for _, pat := range list {
		if strings.HasSuffix(pat, "-") {
			if strings.HasPrefix(u, pat) {
				return true
			}
		} else if u == pat {
			return true
		}
	}
	return false
}

func isCoreUnit(u string) bool { return matchUnit(u, coreUnits) }

func watchedUnit(u string) bool { return isCoreUnit(u) || matchUnit(u, supportingUnits) }

func parseFailedUnits(out string) []string {
	var units []string
	for _, line := range strings.Split(out, "\n") {
		if fs := strings.Fields(line); len(fs) > 0 && strings.Contains(fs[0], ".") && watchedUnit(fs[0]) {
			units = append(units, fs[0])
		}
	}
	return units
}

func summarize(in healthInputs) HealthSummary {
	var checks []HealthCheck
	add := func(c HealthCheck) { checks = append(checks, c) }

	// Internet lines.
	var enabled, up, connecting []string
	for _, w := range in.WANs {
		if !w.Enabled {
			continue
		}
		enabled = append(enabled, w.Name)
		switch w.State {
		case "up":
			up = append(up, w.Name)
		case "connecting":
			connecting = append(connecting, w.Name)
		}
	}
	internet := HealthCheck{ID: "internet", Page: "/routing/gateways", Level: HealthOK, Title: "Internet connected"}
	switch {
	case len(enabled) == 0:
		internet.Level, internet.Title, internet.Page = HealthCritical, "No internet line is enabled", "/interfaces/wan"
	case len(up) == 0 && len(connecting) > 0:
		internet.Level, internet.Title = HealthWarning, "Connecting to the internet"
		internet.Detail = strings.Join(connecting, ", ") + " not checked yet"
	case len(up) == 0:
		internet.Level, internet.Title = HealthCritical, "Internet offline"
		internet.Detail = "No line is answering health checks"
	case len(up) < len(enabled):
		internet.Level = HealthWarning
		internet.Title = fmt.Sprintf("%d of %d lines down", len(enabled)-len(up), len(enabled))
		internet.Detail = "Traffic is on " + strings.Join(up, ", ")
	default:
		if len(up) > 1 {
			internet.Detail = fmt.Sprintf("All %d lines up", len(up))
		} else {
			internet.Detail = up[0] + " is up"
		}
	}
	add(internet)

	if in.Degraded != nil {
		add(HealthCheck{ID: "settings", Level: HealthCritical, Title: "Settings not fully loaded", Page: "/system/history",
			Detail: in.Degraded.Reason})
	} else if in.RecoveryWarning != "" {
		add(HealthCheck{ID: "settings", Level: HealthWarning, Title: "Some settings were not applied", Detail: in.RecoveryWarning})
	}

	dnsAlertAdded := false
	if d := in.DNS; d != nil {
		switch d.State {
		case "down":
			dnsAlertAdded = true
			add(HealthCheck{ID: "dns", Level: HealthCritical, Title: "Encrypted DNS is not answering", Page: "/services/dns",
				Detail: "No DNS server can be reached, so names do not resolve"})
		case "fallback":
			dnsAlertAdded = true
			add(HealthCheck{ID: "dns", Level: HealthWarning, Title: "DNS is not encrypted right now", Page: "/services/dns",
				Detail: "The encrypted servers cannot be reached; the ISP's servers answer meanwhile"})
		}
	}
	if in.DNSResolver != nil && (!dnsAlertAdded || in.DNSResolver.ID != "dns") {
		add(*in.DNSResolver)
	}

	if len(in.FailedUnits) > 0 {
		lvl := HealthWarning
		for _, u := range in.FailedUnits {
			if isCoreUnit(u) {
				lvl = HealthCritical
			}
		}
		title := "A service has stopped"
		if len(in.FailedUnits) > 1 {
			title = fmt.Sprintf("%d services have stopped", len(in.FailedUnits))
		}
		add(HealthCheck{ID: "services", Level: lvl, Title: title, Page: "/status/events",
			Detail: strings.Join(in.FailedUnits, ", ")})
	}

	if n, max := in.Conntrack[0], in.Conntrack[1]; max > 0 {
		pct := float64(n) * 100 / float64(max)
		c := HealthCheck{ID: "connections", Page: "/diagnostics",
			Detail: fmt.Sprintf("%d of %d connection slots in use", n, max)}
		switch {
		case pct >= 90:
			c.Level, c.Title = HealthCritical, "Connection table almost full"
			c.Detail += "; new connections are being dropped or soon will be"
			add(c)
		case pct >= 75:
			c.Level, c.Title = HealthWarning, "Connection table filling up"
			add(c)
		}
	}

	if avail, total := in.Mem[0], in.Mem[1]; total > 0 {
		pct := float64(avail) * 100 / float64(total)
		c := HealthCheck{ID: "memory", Page: "/", Detail: fmt.Sprintf("%s of %s free", mib(avail), mib(total))}
		switch {
		case pct < 5:
			c.Level, c.Title = HealthCritical, "Memory almost exhausted"
			add(c)
		case pct < 10:
			c.Level, c.Title = HealthWarning, "Memory running low"
			add(c)
		}
	}

	if s := in.Storage; s != nil {
		switch {
		case s.Live:
			add(HealthCheck{ID: "storage", Level: HealthWarning, Title: "Running from the installation disc", Page: "/system/update",
				Detail: "Settings are kept in memory only. To install, choose Install to disk on the console"})
		case s.InMemory:
			add(HealthCheck{ID: "storage", Level: HealthCritical, Title: "Settings are not being saved", Page: "/system/update",
				Detail: "No settings partition was found on the system disk; changes are lost at the next restart"})
		case s.Total > 0 && (s.Free < 16<<20 || float64(s.Free)*100/float64(s.Total) < 5):
			add(HealthCheck{ID: "storage", Level: HealthCritical, Title: "Settings partition full", Page: "/system/update",
				Detail: fmt.Sprintf("%s free; settings and history may not save", mib(s.Free))})
		case s.Total > 0 && float64(s.Free)*100/float64(s.Total) < 15:
			add(HealthCheck{ID: "storage", Level: HealthWarning, Title: "Settings partition filling up", Page: "/system/update",
				Detail: fmt.Sprintf("%s of %s free", mib(s.Free), mib(s.Total))})
		}
	}

	if t := in.TempC; t > 0 {
		crit, warn := 95.0, 85.0
		if in.TempMax > 0 {
			crit, warn = in.TempMax-5, in.TempMax-15
		}
		c := HealthCheck{ID: "temperature", Page: "/", Detail: fmt.Sprintf("%.0f °C", t)}
		switch {
		case t >= crit:
			c.Level, c.Title = HealthCritical, "Running very hot"
			add(c)
		case t >= warn:
			c.Level, c.Title = HealthWarning, "Running hot"
			add(c)
		}
	}

	if in.ConfigWarning != "" {
		add(HealthCheck{ID: "config", Level: HealthWarning, Title: "Settings need an update", Page: "/system/ha",
			Detail: in.ConfigWarning})
	}

	if ha := in.HA; ha != nil && ha.Enabled {
		switch {
		case ha.VRRPState == "fault":
			add(HealthCheck{ID: "ha", Level: HealthCritical, Title: "High Availability fault", Page: "/system/ha",
				Detail: "VRRP is in FAULT state on this node"})
		case ha.PeerReachable && ha.VRRPState == "master" && ha.PeerState == "master":
			add(HealthCheck{ID: "ha", Level: HealthCritical, Title: "Both HA nodes are MASTER", Page: "/system/ha",
				Detail: "Both nodes hold the virtual IPs; check the sync network"})
		case ha.Maintenance:
			add(HealthCheck{ID: "ha", Level: HealthWarning, Title: "High Availability paused", Page: "/system/ha",
				Detail: "VRRP is stopped on this node; resume it to restore redundancy"})
		case !ha.PeerReachable:
			detail := "No heartbeat from " + ha.PeerAddress
			if ha.LastError != "" {
				detail = ha.LastError
			}
			add(HealthCheck{ID: "ha", Level: HealthWarning, Title: "HA peer unreachable", Page: "/system/ha", Detail: detail})
		case ha.SyncPaused:
			add(HealthCheck{ID: "ha", Level: HealthWarning, Title: "HA sync paused", Page: "/system/ha",
				Detail: ha.LastError})
		case !ha.InSync:
			add(HealthCheck{ID: "ha", Level: HealthWarning, Title: "HA settings out of sync", Page: "/system/ha",
				Detail: "The standby node's settings differ from the primary's"})
		}
	}

	sum := HealthSummary{Level: HealthOK, Checks: checks}
	for _, c := range checks {
		if healthRank[c.Level] > healthRank[sum.Level] {
			sum.Level = c.Level
		}
	}
	return sum
}

// mib states a memory or disk size in binary units, as the kernel, the
// hypervisors and the partition layout do: 1 GiB is 1024 MiB.
func mib(b uint64) string {
	if b >= 10<<30 {
		return strconv.FormatUint(b>>30, 10) + " GiB"
	}
	if b >= 1<<30 {
		return strconv.FormatFloat(float64(b)/(1<<30), 'f', 1, 64) + " GiB"
	}
	return strconv.FormatUint(b>>20, 10) + " MiB"
}

// failedUnits caches `systemctl --failed` for a few seconds: the
// dashboard asks for the status every two seconds.
type failedUnits struct {
	mu    sync.Mutex
	at    time.Time
	units []string
	seen  map[string]bool
}

func (f *failedUnits) get(sys System, ev *Events) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.at) < 10*time.Second {
		return f.units
	}
	f.at = time.Now()
	out, err := sys.Run("systemctl", "list-units", "--failed", "--plain", "--no-legend", "--no-pager")
	if err != nil {
		f.units = nil
		return nil
	}
	f.units = parseFailedUnits(out)
	if ev != nil {
		now := make(map[string]bool, len(f.units))
		for _, u := range f.units {
			now[u] = true
			if !f.seen[u] {
				lvl := LevelWarn
				if isCoreUnit(u) {
					lvl = LevelError
				}
				ev.Add(lvl, "Service stopped: %s", u)
			}
		}
		for u := range f.seen {
			if !now[u] {
				ev.Add(LevelSuccess, "Service recovered: %s", u)
			}
		}
		f.seen = now
	}
	return f.units
}

func (f *failedUnits) invalidate() {
	f.mu.Lock()
	f.at = time.Time{}
	f.units = nil
	f.seen = nil
	f.mu.Unlock()
}

// ResetFailed clears systemd's failed unit flags and forces the next health
// check to query systemd immediately.
func (a *Agent) ResetFailed(who string) error {
	if !a.sys.DryRun() {
		if _, err := a.sys.Run("systemctl", "reset-failed"); err != nil {
			return err
		}
	}
	a.failed.invalidate()
	if who != "" {
		a.events.Add(LevelInfo, "Failed service alerts cleared by %s", who)
	} else {
		a.events.Add(LevelInfo, "Failed service alerts cleared")
	}
	return nil
}

// settingsStorage looks at the filesystem the settings live on.
func settingsStorage() *storageInfo {
	var st syscall.Statfs_t
	if syscall.Statfs(StateDir, &st) != nil {
		return nil
	}
	const tmpfsMagic = 0x01021994
	cmdline, _ := os.ReadFile("/proc/cmdline")
	return &storageInfo{
		InMemory: st.Type == tmpfsMagic,
		Live:     slices.Contains(strings.Fields(string(cmdline)), "gatenova.live"),
		Free:     st.Bavail * uint64(st.Bsize),
		Total:    st.Blocks * uint64(st.Bsize),
	}
}

// hottest returns the highest temperature any thermal zone reports, and
// that zone's critical trip point when it has one.
func hottest() (temp, crit float64) {
	zones, _ := filepath.Glob("/sys/class/thermal/thermal_zone*")
	for _, z := range zones {
		t := float64(readUint(z+"/temp")) / 1000
		if t <= temp || t > 150 {
			continue
		}
		temp, crit = t, 0
		for i := 0; i < 16; i++ {
			kind, err := os.ReadFile(fmt.Sprintf("%s/trip_point_%d_type", z, i))
			if err != nil {
				break
			}
			if strings.TrimSpace(string(kind)) == "critical" {
				crit = float64(readUint(fmt.Sprintf("%s/trip_point_%d_temp", z, i))) / 1000
			}
		}
	}
	return temp, crit
}

// healthSummary gathers the inputs from the running system.
func (a *Agent) healthSummary(cfg *config.Config, wans []WANStatus, si SystemInfo) HealthSummary {
	a.mu.Lock()
	deg := a.degraded
	cfgWarn := a.configWarn
	recovery := a.recoveryWarningLocked()
	a.mu.Unlock()
	in := healthInputs{WANs: wans, Degraded: deg, RecoveryWarning: recovery, ConfigWarning: cfgWarn, DNS: a.encryptedInfo(cfg),
		DNSResolver: a.dnsNovaHealthCheck(cfg),
		Conntrack:   [2]uint64{si.Conntrack, si.ConntrackMax},
		Mem:         [2]uint64{si.MemTotal - si.MemUsed, si.MemTotal},
		HA:          a.HAStatus()}
	if !a.sys.DryRun() {
		in.FailedUnits = a.failed.get(a.sys, a.events)
		in.Storage = settingsStorage()
		in.TempC, in.TempMax = hottest()
	}
	return summarize(in)
}
