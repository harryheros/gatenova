// Package agent is the privileged half of GateNova. It owns the config,
// renders it, applies it to the system, watches WAN health and collects
// statistics. It accepts only structured requests over a local socket;
// it never runs anything the web side hands it.
package agent

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/user"
	"sort"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

const sshUnit = "gatenova-ssh.service"

type Agent struct {
	sys     System
	store   *store
	Version string

	mu        sync.Mutex
	draftID   string
	expiredID string
	running   *config.Config
	candidate *config.Config
	applied   *gen.Output
	// appliedCfg is what applied was made from: a change is compared with it.
	appliedCfg *config.Config
	cleanup    map[string]string // obsolete path to component, independent of applied
	pending    *pendingConfirm
	expiryErr  error // Result for a confirmation arriving after the timer.
	bootTime   time.Time
	// degraded is set when the router could not get back to its saved
	// settings (a failed rollback, or a firewall that did not load at
	// boot): what runs may be a mix of settings. Reapply clears it.
	degraded      *Degraded
	applyWarnings []string // non-fatal steps in the last completed apply
	linkWarning   string   // until the next networkd reload
	// configWarn holds the validation messages when a running config saved
	// by an earlier version passed ValidateSaved but not Validate.
	configWarn  string
	listWarning string // last list warning during firewall replacement, under mu

	events  *Events
	stats   *Stats
	health  *Health
	ddns    *ddnsState
	notify  *notifier
	syslog  *syslogState
	usage   *Usage
	quality *Quality

	dnsProxy    *dnsProxyState
	dnsNova     *dnsNovaState
	dnsActivity *dnsActivityTracker
	blocklists  *blocklistState
	threatFeeds *threatFeedState
	country     *countryState
	ha          *haState
	captureMu   sync.Mutex
	fwLogMu     sync.Mutex
	fwLogSince  time.Time
	failed      failedUnits
	upd         *updater
	sched       *schedules
	pause       *pauses
	known       *knownDevices
	// newDeviceKick asks the new device check to look now (a DHCP lease).
	newDeviceKick chan struct{}
	// wake sends a Wake-on-LAN packet (wake.go); tests record it instead.
	wake func(ifname string, dst netip.AddrPort, pkt []byte) error
}

// Degraded explains why the running system may not match the saved settings.
type Degraded struct {
	Since  time.Time `json:"since"`
	Reason string    `json:"reason"`
}

type pendingConfirm struct {
	id       string
	previous *config.Config
	next     *config.Config
	changes  []config.Change
	deadline time.Time
	window   time.Duration
	timer    *time.Timer
	user     string
}

func New(sys System, version string) *Agent {
	a := &Agent{sys: sys, store: &store{sys: sys}, Version: version, bootTime: time.Now(), ddns: &ddnsState{last: map[string]DDNSStatus{}}, notify: newNotifier(), syslog: &syslogState{}, usage: newUsage(UsagePath), quality: newQuality(QualityPath), dnsProxy: &dnsProxyState{}, dnsNova: newDNSNovaState(), dnsActivity: newDNSActivityTracker(), blocklists: newBlocklistState(), threatFeeds: &threatFeedState{}, country: &countryState{}, ha: newHAState(), upd: newUpdater(), sched: newSchedules(), pause: newPauses(PausePath), known: newKnownDevices(KnownPath), newDeviceKick: make(chan struct{}, 1), wake: sendWake}
	if sys.DryRun() {
		a.wake = dryWake
		a.notify.deliver = func(_ config.Notify, _, ch string, m message) error {
			slog.Info("dry-run notification", "channel", ch, "title", m.Title)
			return nil
		}
	}
	agentVersion = version
	a.events = NewEvents()
	a.stats = NewStats(sys.DryRun())
	a.health = NewHealth(a)
	return a
}

// Load reads the running config, creating the factory default on first
// boot. A candidate left over from before a reboot is kept.
func (a *Agent) Load() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.store.loadConfig(RunningPath)
	switch {
	case err == nil:
		if verr := c.Validate(); verr != nil {
			if c.ValidateSaved() != nil {
				return fmt.Errorf("running config is invalid: %w", verr)
			}
			// Saved by an earlier version, which accepted it: keep the
			// router running and ask for the fix (the next edit needs it).
			slog.Warn("the running config does not meet a rule added in this version", "err", verr)
			var msgs []string
			var ve *config.ValidationError
			if errors.As(verr, &ve) {
				for _, e := range ve.Errors {
					msgs = append(msgs, e.Message)
				}
			}
			msg := strings.Join(msgs, "; ")
			a.configWarn = msg
			a.events.Add(LevelWarn, "Settings from an earlier version need a change before others can be applied: %s.", msg)
		}
	case isNotExist(err):
		c = config.Default(a.firstBootNICs())
		if err := c.Validate(); err != nil {
			return fmt.Errorf("factory default invalid: %w", err)
		}
		if err := a.store.saveConfig(RunningPath, c); err != nil {
			return err
		}
		_, _ = a.store.addHistory(c, []config.Change{{Section: "system", Text: "Factory defaults"}}, "factory", "")
	default:
		return err
	}
	if u := a.store.unknown; len(u) > 0 {
		slog.Warn("settings from a newer version are ignored", "fields", u)
		a.events.Add(LevelWarn, "The saved settings include %d from a newer GateNova version (%s); this version ignores them, and they are dropped if you apply a change here.", len(u), strings.Join(u, ", "))
	}
	a.running = c
	a.draftID = newVersion()
	a.candidate = c.Clone()
	if cand, err := a.store.loadConfig(CandidatePath); err == nil && cand.Validate() == nil {
		a.candidate = cand
	}
	return nil
}

// firstBootNICs orders NICs WAN-first: the port where a DHCP server
// answers becomes the WAN, the rest are bridged into the LAN.
func (a *Agent) firstBootNICs() []string {
	if a.sys.DryRun() {
		nics := demoNICs()[:3]
		return []string{nics[0].Name, nics[1].Name, nics[2].Name}
	}
	out := firstBootOrder(ListNICs(), DetectWAN)
	if len(out) == 0 {
		a.events.Add(LevelWarn, "No network ports were found. Add one and choose Assign interfaces on the console.")
	} else {
		a.events.Add(LevelInfo, "First boot: %s detected as WAN", out[0])
	}
	return out
}

// firstBootOrder puts the WAN port first. Without any port it returns
// nothing, and the factory settings name placeholder ports: the router
// still starts (and its console can assign ports once there are some)
// instead of failing on settings with an empty port name.
func firstBootOrder(nics []NIC, detect func([]NIC) string) []string {
	if len(nics) == 0 {
		return nil
	}
	wan := detect(nics)
	out := []string{wan}
	for _, n := range nics {
		if n.Name != wan {
			out = append(out, n.Name)
		}
	}
	return out
}

// Boot renders everything and loads the parts that must exist before any
// interface comes up: the firewall and kernel settings.
func (a *Agent) Boot() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.syncBlocklistOnBoot()
	out, err := gen.Render(a.running)
	if err != nil {
		return err
	}
	rt, ifindexes, missingV6 := a.collectDNSRuntimeWithSeam(a.running)
	dnsFiles, revName := gen.RenderDNSNova(a.running, rt)
	out.Components["dns"] = dnsFiles
	out.DNSRevName = revName
	hostsContent := gen.RenderHosts(a.running, a.readDHCPLeases())
	out.Components["hosts"] = []gen.File{{Path: gen.HostsPath, Content: hostsContent, Mode: 0o644}}
	a.dnsNova.mu.Lock()
	a.dnsNova.lastIfIndex = ifindexes
	a.dnsNova.pendingIfRebind = map[string]bool{}
	a.dnsNova.rebindErr = ""
	a.dnsNova.missingIPv6 = missingV6
	a.dnsNova.mu.Unlock()
	a.dnsNova.hostsMu.Lock()
	a.dnsNova.lastHosts = hostsContent
	a.dnsNova.hostsMu.Unlock()
	for _, name := range out.ComponentNames() {
		for _, f := range out.Components[name] {
			if f.Path == gen.NftPath {
				continue
			}
			if err := a.writeFile(f); err != nil {
				return err
			}
		}
	}
	a.applySysctl(out)
	if err := a.installFirewall(a.running, out.Components["nft"][0].Content, false); err != nil {
		// Never come up without a firewall: load a minimal lockdown set.
		slog.Error("ruleset failed, loading lockdown", "err", err)
		if _, lerr := a.sys.RunStdin(lockdownRulesetFor(a.running), "nft", "-f", "-"); lerr != nil {
			return fmt.Errorf("%w (lockdown ruleset also failed: %v)", err, lerr)
		}
		a.events.Add(LevelError, "Firewall rules failed to load, running in lockdown (only the web interface is reachable from the LAN): %v", err)
		// Still start DHCP and DNS so LAN devices get an address and can
		// reach the web interface, but keep the firewall marked as not
		// applied so the next apply loads it.
		rest := *out
		rest.Components = map[string][]gen.File{}
		for name, files := range out.Components {
			if name != "nft" {
				rest.Components[name] = files
			}
		}
		a.applied = &rest
		a.degraded = &Degraded{Since: time.Now(), Reason: "The firewall rules failed to load at startup: " + err.Error()}
		return err
	}

	a.schedulesApplied(a.running, true)
	a.pausesLoaded()
	a.applied = out
	a.appliedCfg = a.running.Clone()
	return nil
}

// Start launches the background loops and the services that depend on
// networkd being up.
func (a *Agent) Start() {
	a.mu.Lock()
	out := a.applied
	a.mu.Unlock()
	if out != nil {
		a.startServices(out)
	}
	go a.stats.Run(a)
	go a.health.Run()
	go a.ddnsLoop()
	go a.notifyLoop()
	go a.usageLoop()
	go a.dnsWatchLoop()
	go a.dnsReconcileLoop()
	go a.hostsSyncLoop()
	go a.blocklistLoop()
	go a.threatFeedLoop()
	go a.countryLoop()
	go a.haLoop()
	go a.updateLoop()
	go a.scheduleLoop()
	go a.newDeviceLoop()
	a.loadPauses()
	a.events.Add(LevelInfo, "GateNova %s started", a.Version)
}

// State is what the UI needs to render the pending-changes banner.
type State struct {
	DraftID      string          `json:"draft_id"`
	Running      *config.Config  `json:"running"`
	Candidate    *config.Config  `json:"candidate"`
	Changes      []config.Change `json:"changes"`
	NeedsConfirm bool            `json:"needs_confirm"`
	// ConfirmSeconds is how long applying the candidate would wait for
	// confirmation (longer than the setting when a LAN address changes).
	ConfirmSeconds  int           `json:"confirm_seconds"`
	Confirm         *ConfirmState `json:"confirm,omitempty"`
	Degraded        *Degraded     `json:"degraded,omitempty"`
	RecoveryWarning string        `json:"recovery_warning,omitempty"`
	Version         string        `json:"version"`
}

type ConfirmState struct {
	ID       string          `json:"id"`
	Deadline time.Time       `json:"deadline"`
	Seconds  int             `json:"seconds"` // the whole window, for the countdown ring
	Changes  []config.Change `json:"changes"`
}

func (p *pendingConfirm) state() *ConfirmState {
	return &ConfirmState{ID: p.id, Deadline: p.deadline, Seconds: int(p.window.Round(time.Second) / time.Second), Changes: p.changes}
}

func (a *Agent) State() State {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stateLocked()
}

func (a *Agent) stateLocked() State {
	ch := config.Diff(a.running, a.candidate)
	st := State{DraftID: a.draftID, Running: a.running, Candidate: a.candidate, Changes: ch, NeedsConfirm: config.NeedsConfirm(ch), Version: a.Version,
		ConfirmSeconds: int(confirmWindow(a.running, a.candidate) / time.Second), Degraded: a.degraded, RecoveryWarning: a.recoveryWarningLocked()}
	if a.pending != nil {
		st.Confirm = a.pending.state()
	}
	if st.Changes == nil {
		st.Changes = []config.Change{}
	}
	return st
}

// SetCandidate stores an edited config. It must validate; partial or
// broken configs are never stored.
func (a *Agent) SetCandidate(c *config.Config) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.editLocked(c)
}

func (a *Agent) editLocked(c *config.Config) error {
	c.Normalize()
	if err := c.Validate(); err != nil {
		return err
	}
	if a.pending != nil {
		return ErrConfirmPending
	}
	return a.setCandidateLocked(c)
}

// setCandidateLocked saves the draft and only then makes it the current one:
// after a failed save the old draft is in effect, now and after a restart.
func (a *Agent) setCandidateLocked(c *config.Config) error {
	if err := a.store.saveConfig(CandidatePath, c); err != nil {
		return fmt.Errorf("the pending changes could not be saved and stay as they were: %w", err)
	}
	a.draftID = newVersion()
	a.candidate = c
	return nil
}

func (a *Agent) Discard() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.discardLocked()
}

func (a *Agent) discardLocked() error {
	if a.pending != nil {
		return ErrConfirmPending
	}
	return a.setCandidateLocked(a.running.Clone())
}

var ErrNoChanges = errors.New("nothing to apply")
var ErrConfirmPending = errors.New("a previous change is waiting for confirmation")

type ApplyResult struct {
	Changes  []config.Change `json:"changes"`
	Reloaded []string        `json:"reloaded"`
	Confirm  *ConfirmState   `json:"confirm,omitempty"`
	Duration string          `json:"duration"`
}

// Apply makes the candidate live. Changes that could cut off the
// administrator are held for confirmation and rolled back automatically.
func (a *Agent) Apply() (*ApplyResult, error) { return a.ApplyAs("") }

// by names who did something, for event texts.
func by(user string) string {
	if user == "" {
		return ""
	}
	return " by " + user
}

// ApplyAs applies the candidate on behalf of user (for history and events).
func (a *Agent) ApplyAs(user string) (*ApplyResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.applyAsLocked(user)
}

func (a *Agent) applyAsLocked(user string) (*ApplyResult, error) {
	if a.pending != nil {
		return nil, ErrConfirmPending
	}
	changes := config.Diff(a.running, a.candidate)
	if len(changes) == 0 {
		return nil, ErrNoChanges
	}
	start := time.Now()
	next := a.candidate.Clone()
	// After a failed rollback the system may differ from what a.applied
	// records, so everything is reloaded.
	reloaded, err := a.applyLocked(next, a.degraded != nil)
	if err != nil {
		// Put the previous state back so a half-applied change never sticks.
		if err := a.rollBackLocked(a.running, err); err != nil {
			return nil, err
		}
		a.events.Add(LevelError, "Apply failed and was reverted: %v", err)
		return nil, err
	}
	res := &ApplyResult{Changes: changes, Reloaded: reloaded}
	go a.closeNewlyBlocked(a.running.Clone(), next.Clone())
	if config.NeedsConfirm(changes) {
		d := confirmWindow(a.running, next)
		a.draftID = newVersion()
		p := &pendingConfirm{id: newVersion(), previous: a.running, next: next, changes: changes, deadline: time.Now().Add(d), window: d, user: user}
		p.timer = time.AfterFunc(d, func() { a.confirmTimeout(p) })
		a.pending = p
		a.expiryErr = nil
		a.expiredID = ""
		a.running = next
		a.degraded = nil
		res.Confirm = p.state()
		a.events.Add(LevelInfo, "Applied %d change(s)%s; waiting for confirmation", len(changes), by(user))
	} else {
		// Only what is on disk survives a reboot: if the new settings cannot
		// be saved, the router goes back to the saved ones instead of running
		// something a restart would silently undo.
		if err := a.store.saveConfig(RunningPath, next); err != nil {
			if err := a.rollBackLocked(a.running, fmt.Errorf("the settings could not be saved: %w", err)); err != nil {
				return nil, err
			}
			a.events.Add(LevelError, "The new settings could not be saved and were reverted: %v", err)
			return nil, fmt.Errorf("the settings could not be saved, so the change was reverted: %w", err)
		}
		a.running = next
		a.degraded = nil
		a.configWarn = ""
		a.recordLocked(changes, "", user)
		a.events.Add(LevelSuccess, "Applied %d change(s)%s", len(changes), by(user))
		a.notifyChanges(changes, user)
		a.syncCommittedLocked()
	}
	res.Duration = time.Since(start).Round(time.Millisecond).String()
	return res, nil
}

// confirmWindow is how long a held change from prev to next waits for
// confirmation. A new LAN address means the administrator's computer has
// to get a new lease before it can reach the router again: allow for that.
func confirmWindow(prev, next *config.Config) time.Duration {
	d := time.Duration(next.Management.ConfirmSeconds) * time.Second
	if lanAddressChanged(prev, next) && d < 3*time.Minute {
		d = 3 * time.Minute
	}
	return d
}

// restoreLocked loads cfg (the saved settings) back onto the system after
// a change failed. If even that fails, the router is marked degraded:
// some parts may still run the failed change.
func (a *Agent) restoreLocked(cfg *config.Config) error {
	a.running = cfg
	if _, err := a.applyLocked(cfg, true); err != nil {
		a.degraded = &Degraded{Since: time.Now(), Reason: "Going back to the saved settings did not complete: " + err.Error()}
		a.events.Add(LevelError, "Going back to the saved settings did not complete; GateNova may be running a mix of old and new settings: %v", err)
		slog.Error("restore failed", "err", err)
		return err
	}
	a.degraded = nil
	return nil
}

// rollBackLocked goes back to cfg because a change failed with cause. It
// returns nil when that worked. Otherwise the router is degraded, and the
// error and the event say so: neither may read as if the change was undone.
func (a *Agent) rollBackLocked(cfg *config.Config, cause error) error {
	err := a.restoreLocked(cfg)
	if err == nil {
		return nil
	}
	a.events.Add(LevelError, "The change that failed: %v", cause)
	return fmt.Errorf("%w. Going back to the saved settings did not complete either: %w", cause, err)
}

// A warning must not force every later edit through a full reload. Read
// retryable features under their own locks so a successful retry clears
// the warning without an unrelated edit. The caller holds a.mu.
func (a *Agent) recoveryWarningLocked() string {
	if a.degraded != nil {
		return ""
	}
	parts := append([]string(nil), a.applyWarnings...)
	if len(a.cleanup) > 0 {
		var paths []string
		for path := range a.cleanup {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		parts = append(parts, "Removal of "+strings.Join(paths, ", "))
	}
	if a.linkWarning != "" {
		parts = append(parts, a.linkWarning)
	}
	a.health.mu.Lock()
	if a.health.ruleWarning {
		parts = append(parts, "Routing rules")
	}
	a.health.mu.Unlock()
	a.sched.mu.Lock()
	if a.sched.loadFailed {
		parts = append(parts, "Scheduled rules")
	}
	a.sched.mu.Unlock()
	a.pause.mu.Lock()
	if a.pause.loadFailed {
		parts = append(parts, "Paused devices")
	}
	a.pause.mu.Unlock()
	a.country.mu.Lock()
	if a.country.loadErr != "" {
		parts = append(parts, "Country lists")
	}
	a.country.mu.Unlock()
	a.threatFeeds.mu.Lock()
	if a.threatFeeds.loadErr != "" {
		parts = append(parts, "Threat lists")
	}
	a.threatFeeds.mu.Unlock()
	if len(parts) == 0 {
		return ""
	}
	return "Not fully applied: " + strings.Join(parts, ", ") + "."
}

// Reapply loads the saved settings onto the system again, every part of
// them. It is the way out of a degraded state.
func (a *Agent) Reapply(user string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending != nil {
		return ErrConfirmPending
	}
	if err := a.restoreLocked(a.running); err != nil {
		return err
	}
	if a.recoveryWarningLocked() == "" {
		a.events.Add(LevelSuccess, "Saved settings loaded again%s", by(user))
	}
	return nil
}

// Confirm keeps a held change.
func (a *Agent) Confirm() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.confirmLocked()
}

func (a *Agent) confirmLocked() error {
	if a.pending == nil {
		if a.expiryErr != nil {
			return a.expiryErr
		}
		return errors.New("nothing is waiting for confirmation")
	}
	p := a.pending
	// The timer may be waiting for this same lock.
	if !time.Now().Before(p.deadline) {
		return a.expireLocked()
	}
	p.timer.Stop()
	a.pending = nil
	if err := a.store.saveConfig(RunningPath, p.next); err != nil {
		// Unsaved, the change would vanish at the next restart anyway.
		a.draftID = newVersion()
		a.candidate = p.next
		if err := a.rollBackLocked(p.previous, fmt.Errorf("the settings could not be saved: %w", err)); err != nil {
			return err
		}
		a.syncCommittedLocked()
		a.events.Add(LevelError, "The confirmed changes could not be saved and were rolled back: %v", err)
		return fmt.Errorf("the settings could not be saved, so the change was rolled back: %w", err)
	}
	a.configWarn = ""
	a.recordLocked(p.changes, "", p.user)
	a.events.Add(LevelSuccess, "Changes confirmed%s", by(p.user))
	a.notifyChanges(p.changes, p.user)
	a.syncCommittedLocked()
	return nil
}

// Revert undoes a held change right away.
func (a *Agent) Revert() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.revertLocked("Changes reverted")
}

// confirmTimeout reverts p if it is still the pending change. A timer that
// fired while its change was being confirmed must not revert a newer one.
func (a *Agent) confirmTimeout(p *pendingConfirm) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil || a.pending != p {
		return
	}
	a.expireLocked()
}

func (a *Agent) expireLocked() error {
	a.expiredID = a.pending.id
	const msg = "Changes were not confirmed in time and have been rolled back"
	if err := a.revertLocked(msg); err != nil {
		a.expiryErr = fmt.Errorf("confirmation expired and rollback failed: %w", err)
	} else {
		a.expiryErr = errors.New(msg)
	}
	return a.expiryErr
}

func lanAddressChanged(a, b *config.Config) bool {
	old := map[string]string{}
	for _, l := range a.LANs {
		old[l.ID] = l.Address
	}
	for _, l := range b.LANs {
		if prev, ok := old[l.ID]; ok && prev != l.Address {
			return true
		}
	}
	return false
}

func (a *Agent) revertLocked(msg string) error {
	if a.pending == nil {
		return errors.New("nothing is waiting for confirmation")
	}
	p := a.pending
	p.timer.Stop()
	a.pending = nil
	// The rejected change stays as the candidate so the user can fix it.
	a.draftID = newVersion()
	a.candidate = p.next
	_ = a.store.saveConfig(CandidatePath, a.candidate)
	if err := a.restoreLocked(p.previous); err != nil {
		return err
	}
	a.syncCommittedLocked()
	a.events.Add(LevelWarn, "%s", msg)
	return nil
}

// recordLocked follows a saved change: the candidate starts over from the
// running settings and the change goes into the history. Neither is part
// of the change itself, so a failure here is reported but not returned.
func (a *Agent) recordLocked(changes []config.Change, note, user string) {
	a.draftID = newVersion()
	a.candidate = a.running.Clone()
	_ = a.store.saveConfig(CandidatePath, a.candidate)
	if _, err := a.store.addHistory(a.running, changes, note, user); err != nil {
		a.events.Add(LevelWarn, "The change was saved, but its history entry could not be written: %v", err)
	}
}

func (a *Agent) History() []HistoryEntry { return a.store.history() }

func (a *Agent) Snapshot(id int) (*config.Config, error) { return a.store.snapshot(id) }

// Restore loads an old snapshot into the candidate. The user reviews the
// diff and applies it like any other change.
func (a *Agent) Restore(id int) error {
	c, err := a.store.snapshot(id)
	if err != nil {
		return err
	}
	return a.SetCandidate(c)
}

// applyLocked renders cfg and pushes only the components whose output
// changed. force reloads everything (used for rollback).
func (a *Agent) applyLocked(cfg *config.Config, force bool) ([]string, error) {
	old := a.applied
	healthy := a.health.HealthySet()
	st := &gen.NftState{HealthyWANs: healthy}
	if !a.sys.DryRun() {
		st.WANNets4, st.WANNets6 = wanNets(cfg)
	}
	out, err := gen.RenderWithNftState(cfg, st)
	if err != nil {
		return nil, err
	}
	nft := out.Components["nft"][0].Content
	// In a High Availability pair only the MASTER serves DHCP.
	out.Components["dnsmasq"] = gen.RenderDnsmasq(cfg, a.haDHCPActive(cfg))

	var reloaded []string
	changed := func(name string) bool {
		if force || old == nil {
			return true
		}
		return !sameFiles(old.Components[name], out.Components[name])
	}
	// Track each applied component incrementally so a partial failure followed
	// by rollback removes newly written files, netdevs, and PPPoE services.
	track := &gen.Output{Components: map[string][]gen.File{}}
	if old != nil {
		for k, fs := range old.Components {
			track.Components[k] = fs
		}
		track.QoS = old.QoS
		track.WANs = old.WANs
		track.DNSRevName = old.DNSRevName
	}
	markApplied := func(name string) {
		if fs, ok := out.Components[name]; ok {
			track.Components[name] = fs
		} else {
			delete(track.Components, name)
		}
		a.applied = track
	}

	// 1. Firewall first. Install the rules and cached lists together.
	nftLoaded := false
	if changed("nft") {
		if err := a.installFirewall(cfg, nft, true); err != nil {
			return nil, err
		}
		a.pausesLoaded()
		nftLoaded = true
		markApplied("nft")
		reloaded = append(reloaded, "firewall")
	}
	// Scheduled rules follow the new settings, also when only their times
	// changed (which leaves the ruleset as it was).
	a.schedulesApplied(cfg, nftLoaded)
	var warnings []string
	if !a.applySysctl(out) {
		warnings = append(warnings, "Kernel settings")
	}

	// 2. Interfaces.
	reloadNetwork := a.retryCleanup(out)
	if changed("networkd") || reloadNetwork {
		if err := a.syncFiles(old, out, "networkd"); err != nil {
			markApplied("networkd")
			return reloaded, err
		}
		markApplied("networkd")
		a.removeStaleNetdevs(old, out)
		if _, err := a.sys.Run("networkctl", "reload"); err != nil {
			return reloaded, err
		}
		a.linkWarning = ""
		for _, l := range linksOf(out) {
			if _, err := a.sys.Run("networkctl", "reconfigure", l); err != nil {
				a.linkWarning = "Interface configuration"
				slog.Warn("reconfigure interface", "link", l, "err", err)
			}
		}
		reloaded = append(reloaded, "interfaces")
	}

	// 3. PPPoE sessions: restart only the WANs whose options changed.
	names := map[string]bool{}
	if old != nil {
		for n := range old.Components {
			names[n] = true
		}
	}
	for n := range out.Components {
		names[n] = true
	}
	var pppNames []string
	for n := range names {
		if strings.HasPrefix(n, "ppp:") {
			pppNames = append(pppNames, n)
		}
	}
	sort.Strings(pppNames)
	for _, n := range pppNames {
		id := strings.TrimPrefix(n, "ppp:")
		unit := "gatenova-ppp@" + id + ".service"
		if _, ok := out.Components[n]; !ok {
			if err := a.stopUnit(unit); err != nil {
				return reloaded, err
			}
			_ = a.syncFiles(old, out, n)
			markApplied(n)
			reloaded = append(reloaded, "pppoe "+id+" stopped")
			continue
		}
		if changed(n) {
			if err := a.syncFiles(old, out, n); err != nil {
				markApplied(n)
				return reloaded, err
			}
			markApplied(n)
			if _, err := a.sys.Run("systemctl", "restart", unit); err != nil {
				return reloaded, err
			}
			reloaded = append(reloaded, "pppoe "+id)
		}
	}

	// 4. DNS (DNSNova) and DHCP (pure-DHCP dnsmasq).
	// Retire legacy dns-proxy if an earlier state still tracked it.
	if old != nil && len(old.Components["dnsproxy"]) > 0 && len(out.Components["dnsproxy"]) == 0 {
		if err := a.stopUnit(dnsProxyUnit); err != nil {
			return reloaded, err
		}
		_ = a.syncFiles(old, out, "dnsproxy")
		markApplied("dnsproxy")
	}
	// Recompute DNSNova config with live interface state (after any networkd
	// changes above) and current hosts file before starting/reloading DNS.
	dnsRT, dnsIfIdx, dnsMissingV6 := a.collectDNSRuntimeWithSeam(cfg)
	dnsFiles, dnsRev := gen.RenderDNSNova(cfg, dnsRT)
	out.Components["dns"] = dnsFiles
	out.DNSRevName = dnsRev
	hostsContent := gen.RenderHosts(cfg, a.readDHCPLeases())
	out.Components["hosts"] = []gen.File{{Path: gen.HostsPath, Content: hostsContent, Mode: 0o644}}
	pendingIfs := a.dnsNova.observeIfIndexes(cfg, dnsIfIdx, dnsMissingV6)

	if changed("hosts") {
		a.dnsNova.hostsMu.Lock()
		herr := a.syncFiles(old, out, "hosts")
		if herr == nil {
			a.dnsNova.lastHosts = hostsContent
		}
		a.dnsNova.hostsMu.Unlock()
		if herr != nil {
			markApplied("hosts")
			return reloaded, herr
		}
		markApplied("hosts")
	}
	if changed("dns") {
		if err := a.applyDNSNovaLocked(old, out); err != nil {
			return reloaded, err
		}
		markApplied("dns")
		track.DNSRevName = dnsRev
		if len(pendingIfs) > 0 {
			if !a.verifyAndCommitIfRebind(pendingIfs, dnsIfIdx, dnsRT.LinkLocals, dnsRev) {
				a.kickDNSReconcile()
			}
		}
		reloaded = append(reloaded, "dns")
	} else if len(pendingIfs) > 0 || a.dnsNova.hasPendingRebind() {
		a.kickDNSReconcile()
	}
	if changed("dnsmasq") {
		if err := a.syncFiles(old, out, "dnsmasq"); err != nil {
			markApplied("dnsmasq")
			return reloaded, err
		}
		markApplied("dnsmasq")
		if _, err := a.sys.Run("systemctl", "restart", "gatenova-dnsmasq.service"); err != nil {
			return reloaded, err
		}
		reloaded = append(reloaded, "dhcp")
	}
	if changed("networkd") {
		a.kickDNSReconcile()
	}

	// 4b. UPnP: its own table survives firewall reloads; recreating it
	// clears every mapping.
	if changed("upnp") {
		if err := a.syncFiles(old, out, "upnp"); err != nil {
			markApplied("upnp")
			return reloaded, err
		}
		markApplied("upnp")
		if len(out.Components["upnp"]) > 0 {
			if _, err := a.sys.Run("nft", "-f", gen.UPnPNftPath); err != nil {
				return reloaded, err
			}
			if _, err := a.sys.Run("systemctl", "restart", "gatenova-upnp.service"); err != nil {
				return reloaded, err
			}
		} else {
			if err := a.stopUnit("gatenova-upnp.service"); err != nil {
				return reloaded, err
			}
			_, _ = a.sys.Run("nft", "delete", "table", "inet", gen.UPnPTable)
		}
		reloaded = append(reloaded, "upnp")
	}

	// 4c. SSH: its own service, which reads the port from its file.
	if changed("ssh") {
		if err := a.syncFiles(old, out, "ssh"); err != nil {
			markApplied("ssh")
			return reloaded, err
		}
		markApplied("ssh")
		if len(out.Components["ssh"]) > 0 {
			if _, err := a.sys.Run("systemctl", "restart", sshUnit); err != nil {
				return reloaded, err
			}
		} else {
			if err := a.stopUnit(sshUnit); err != nil {
				return reloaded, err
			}
		}
		reloaded = append(reloaded, "ssh")
	}

	// 4d. High Availability (VRRP).
	if changed("ha") {
		if err := a.syncFiles(old, out, "ha"); err != nil {
			markApplied("ha")
			return reloaded, err
		}
		markApplied("ha")
		if len(out.Components["ha"]) > 0 {
			// reload-or-restart: a running keepalived rereads its settings
			// without dropping the virtual IPs. A paused node stays paused.
			if !a.ha.paused() {
				if _, err := a.sys.Run("systemctl", "reload-or-restart", haUnit); err != nil {
					return reloaded, err
				}
			}
		} else {
			if err := a.stopUnit(haUnit); err != nil {
				return reloaded, err
			}
		}
		reloaded = append(reloaded, "ha")
	}

	// 5. Runtime state: routing rules, QoS, hostname, time zone.
	a.applied = out
	a.health.Reconfigure(cfg, out)
	qosChanged := old == nil || force || !sameQoS(old.QoS, out.QoS)
	if err := a.applyQoS(old, out); err != nil {
		// A shaper that was asked for and did not load fails the change
		// like any other part. Re-applying an unchanged one (the line went
		// away meanwhile) or a rollback carries on and says so.
		if qosChanged && !force {
			return reloaded, err
		}
		warnings = append(warnings, "Traffic shaping")
		a.events.Add(LevelWarn, "Traffic shaping could not be set up: %v", err)
	} else if qosChanged {
		reloaded = append(reloaded, "qos")
	}
	if !a.applySystem(cfg) {
		warnings = append(warnings, "System settings")
	}
	a.applySyslog(cfg.Syslog, cfg.System.Hostname)
	if !a.applyUpdateSource(cfg.Update) {
		warnings = append(warnings, "Update source")
	}
	a.applyDNSFilter(cfg)
	a.applyThreatFeeds(cfg)
	a.applyCountries(cfg)
	a.applyHA(cfg)
	if !a.reassertDisconnected(cfg) {
		warnings = append(warnings, "Disconnected WANs")
	}
	a.applyWarnings = warnings
	prev := a.appliedCfg
	a.appliedCfg = cfg.Clone()
	if strayPossible(prev, a.appliedCfg) {
		go a.closeStray()
	}
	return reloaded, nil
}

func (a *Agent) startServices(out *gen.Output) {
	if len(out.Components["dns"]) > 0 {
		a.dnsNova.markRestarted(time.Now())
		_, _ = a.sys.Run("systemctl", "start", dnsNovaUnit)
	}
	_, _ = a.sys.Run("systemctl", "start", "gatenova-dnsmasq.service")
	if len(out.Components["upnp"]) > 0 {
		// Loading the table empties it; a restart makes a miniupnpd that
		// outlived the previous agent put its mappings back from the lease
		// file.
		_, _ = a.sys.Run("nft", "-f", gen.UPnPNftPath)
		_, _ = a.sys.Run("systemctl", "restart", "gatenova-upnp.service")
	}
	if len(out.Components["ssh"]) > 0 {
		_, _ = a.sys.Run("systemctl", "start", sshUnit)
	}
	if len(out.Components["ha"]) > 0 {
		_, _ = a.sys.Run("systemctl", "start", haUnit)
	}
	for _, n := range out.ComponentNames() {
		if strings.HasPrefix(n, "ppp:") {
			_, _ = a.sys.Run("systemctl", "start", "gatenova-ppp@"+strings.TrimPrefix(n, "ppp:")+".service")
		}
	}
	a.health.Reconfigure(a.running, out)
	if err := a.applyQoS(nil, out); err != nil {
		a.events.Add(LevelWarn, "Traffic shaping could not be set up: %v", err)
	}
	a.applySystem(a.running)
	a.applySyslog(a.running.Syslog, a.running.System.Hostname)
	a.applyUpdateSource(a.running.Update)
	a.applyDNSFilter(a.running)
	a.applyThreatFeeds(a.running)
	a.applyCountries(a.running)
	a.applyHA(a.running)
}

// writeFile writes one generated file and hands it to its group.
func (a *Agent) writeFile(f gen.File) error {
	if err := a.sys.WriteFile(f.Path, []byte(f.Content), osMode(f.Mode)); err != nil {
		return err
	}
	if f.Group != "" {
		if !a.sys.DryRun() {
			if _, err := user.LookupGroup(f.Group); err != nil {
				slog.Warn("group not found; keeping root ownership", "group", f.Group, "path", f.Path)
				return nil
			}
		}
		if _, err := a.sys.Run("chgrp", f.Group, f.Path); err != nil {
			return err
		}
	}
	return nil
}

// Keep failed removals even after the component disappears from applied.
// Repeated attempts at the same path share one warning until resolved.
func (a *Agent) removeOldFile(name, path string) bool {
	if err := a.sys.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		if a.cleanup == nil {
			a.cleanup = make(map[string]string)
		}
		if _, pending := a.cleanup[path]; !pending {
			a.events.Add(LevelWarn, "Could not remove %s: %v", path, err)
		}
		a.cleanup[path] = name
		return false
	}
	delete(a.cleanup, path)
	return true
}

// A rollback or later edit may need a previously obsolete file again.
// Only a successful rewrite clears the pending removal in that case.
func (a *Agent) retryCleanup(out *gen.Output) bool {
	if len(a.cleanup) == 0 {
		return false
	}
	wanted := make(map[string]bool)
	for _, files := range out.Components {
		for _, f := range files {
			wanted[f.Path] = true
		}
	}
	reload := false
	for path, name := range a.cleanup {
		if !wanted[path] && a.removeOldFile(name, path) && name == "networkd" {
			reload = true
		}
	}
	return reload
}

// syncFiles writes a component's files and removes files it no longer owns.
func (a *Agent) syncFiles(old, out *gen.Output, name string) error {
	keep := map[string]bool{}
	for _, f := range out.Components[name] {
		keep[f.Path] = true
		if err := a.writeFile(f); err != nil {
			return err
		}
		delete(a.cleanup, f.Path)
	}
	if old != nil {
		for _, f := range old.Components[name] {
			if !keep[f.Path] {
				a.removeOldFile(name, f.Path)
			}
		}
	}
	return nil
}

// removeStaleNetdevs deletes bridges, VLANs and tunnels GateNova created
// earlier but no longer configures, or whose definition changed: networkd
// never deletes or updates an existing netdev, and recreates a changed one
// on the next reload.
func (a *Agent) removeStaleNetdevs(old, out *gen.Output) {
	if old == nil {
		return
	}
	keep := map[string]string{}
	for _, f := range out.Components["networkd"] {
		keep[f.Path] = f.Content
	}
	for _, f := range old.Components["networkd"] {
		if now, ok := keep[f.Path]; strings.HasSuffix(f.Path, ".netdev") && (!ok || now != f.Content) {
			for _, line := range strings.Split(f.Content, "\n") {
				if name, ok := strings.CutPrefix(line, "Name="); ok {
					_, _ = a.sys.Run("ip", "link", "del", name)
				}
			}
		}
	}
}

func linksOf(out *gen.Output) []string {
	var links []string
	for _, f := range out.Components["networkd"] {
		if !strings.HasSuffix(f.Path, ".network") {
			continue
		}
		for _, line := range strings.Split(f.Content, "\n") {
			if name, ok := strings.CutPrefix(line, "Name="); ok {
				if _, err := net.InterfaceByName(name); err == nil {
					links = append(links, name)
				}
			}
		}
	}
	return links
}

func (a *Agent) applySysctl(out *gen.Output) bool {
	ok := true
	keys := make([]string, 0, len(out.Sysctl))
	for k := range out.Sysctl {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		path := "/proc/sys/" + strings.ReplaceAll(k, ".", "/")
		if a.sys.DryRun() {
			continue
		}
		if err := writeProc(path, out.Sysctl[k]); err != nil {
			if got, e := a.sys.ReadFile(path); e != nil || strings.TrimSpace(string(got)) != out.Sysctl[k] {
				ok = false
			}
			slog.Debug("sysctl", "key", k, "err", err)
		}
	}
	return ok
}

func (a *Agent) applySystem(c *config.Config) bool {
	if a.sys.DryRun() {
		return true
	}
	ok := true
	if err := setHostname(c.System.Hostname); err != nil {
		ok = false
		slog.Warn("hostname", "err", err)
	}
	// /etc/localtime points at /var/lib/gatenova/localtime (writable).
	_ = a.sys.Remove(StateDir + "/localtime")
	if err := symlink("/usr/share/zoneinfo/"+c.System.Timezone, StateDir+"/localtime"); err != nil {
		ok = false
		slog.Warn("timezone", "err", err)
	}
	return ok
}

func sameFiles(a, b []gen.File) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameQoS(a, b []gen.QoSPlan) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// lockdownRulesetFor builds a minimal lockdown firewall when the generated
// ruleset fails at boot: only LAN interfaces can reach the web interface,
// DNS, and DHCP; WAN traffic is dropped completely.
func lockdownRulesetFor(cfg *config.Config) string {
	httpsPort := 443
	if cfg != nil && cfg.Management.HTTPSPort > 0 && cfg.Management.HTTPSPort != 80 {
		httpsPort = cfg.Management.HTTPSPort
	}
	var lanIfs []string
	if cfg != nil {
		for i := range cfg.LANs {
			lanIfs = append(lanIfs, fmt.Sprintf("%q", cfg.LANs[i].IfName()))
		}
	}
	ifMatch := ""
	if len(lanIfs) > 0 {
		ifMatch = "iifname { " + strings.Join(lanIfs, ", ") + " } "
	}
	var b strings.Builder
	b.WriteString("table inet gatenova\ndelete table inet gatenova\ntable inet gatenova {\n\tchain input {\n")
	b.WriteString("\t\ttype filter hook input priority filter; policy drop;\n")
	b.WriteString("\t\tiif \"lo\" accept\n")
	b.WriteString("\t\tct state established,related accept\n")
	if ifMatch != "" {
		fmt.Fprintf(&b, "\t\t%stcp dport { 80, %d } accept\n", ifMatch, httpsPort)
		fmt.Fprintf(&b, "\t\t%sudp dport { 53, 67 } accept\n", ifMatch)
	} else {
		fmt.Fprintf(&b, "\t\ttcp dport { 80, %d } ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept\n", httpsPort)
	}
	b.WriteString("\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n")
	return b.String()
}

// FlushRules clears policy-routing rules left by a previous agent run.
func (a *Agent) FlushRules() { a.health.FlushRules() }

// A successful stop job alone does not establish the final unit state.
// The units we manage are shipped with the image, including PPP instances.
func (a *Agent) stopUnit(unit string) error {
	if _, err := a.sys.Run("systemctl", "stop", unit); err != nil {
		return fmt.Errorf("stop %s: %w", unit, err)
	}
	state, err := a.sys.Run("systemctl", "show", "--property=ActiveState", "--value", unit)
	if err != nil {
		return fmt.Errorf("check %s after stop: %w", unit, err)
	}
	// A failed unit has stopped too. In particular, pppd exits with
	// status 5 on SIGTERM and systemd can retain that result.
	switch strings.TrimSpace(state) {
	case "inactive", "failed":
		return nil
	case "active", "activating", "deactivating", "reloading":
		return fmt.Errorf("%s is still %s after stop", unit, strings.TrimSpace(state))
	default:
		return fmt.Errorf("cannot verify stop of %s (ActiveState=%q)", unit, strings.TrimSpace(state))
	}
}

// Versions are runtime-only. Loading a saved draft starts a fresh identity.
func newVersion() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// The console owns the whole recovery operation. No web save can intervene
// between replacing the draft and committing the supplied settings.
func (a *Agent) consoleApply(c *config.Config) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.editLocked(c); err != nil {
		return err
	}
	r, err := a.applyAsLocked("")
	if errors.Is(err, ErrNoChanges) {
		return nil
	}
	if err != nil {
		return err
	}
	if r.Confirm != nil {
		return a.confirmLocked()
	}
	return nil
}
