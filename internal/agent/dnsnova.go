package agent

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/dnsproxy"
	"gatenova/internal/gen"
)

const dnsNovaUnit = "gatenova-dnsnova.service"

type dnsNovaState struct {
	mu              sync.Mutex
	client          *dnsnovaClient
	restartedAt     time.Time
	lastIfIndex     map[string]int
	pendingIfRebind map[string]bool
	missingIPv6     []string
	rebindErr       string
	lastApplyErr    string
	reconcileKick   chan struct{}
	hostsKick       chan struct{}
	hostsMu         sync.Mutex
	lastHosts       string
	dryQL           *DNSQueryLogResponse

	// Test seams (nil on real system -> defaults used).
	probeFunc           func(ctx context.Context, network, addr, fqdn, expectIP string) error
	collectRuntimeFunc  func(cfg *config.Config) (gen.DNSNovaRuntime, map[string]int, []string)
	rebindProbeTimeout  time.Duration
	rebindProbeInterval time.Duration
	validateBin         string // defaults to "/usr/bin/dnsnova" when present
}

func newDNSNovaState() *dnsNovaState {
	return &dnsNovaState{
		client:          newDNSNovaClient(gen.DNSNovaControlSock),
		lastIfIndex:     map[string]int{},
		pendingIfRebind: map[string]bool{},
		reconcileKick:   make(chan struct{}, 1),
		hostsKick:       make(chan struct{}, 1),
		validateBin:     "/usr/bin/dnsnova",
	}
}

func (s *dnsNovaState) markRestarted(t time.Time) {
	s.mu.Lock()
	s.restartedAt = t
	s.mu.Unlock()
}

func (s *dnsNovaState) probe(ctx context.Context, network, addr, fqdn, expectIP string) error {
	if s.probeFunc != nil {
		return s.probeFunc(ctx, network, addr, fqdn, expectIP)
	}
	return ProbeLocalDNS(ctx, network, addr, fqdn, expectIP)
}

func (a *Agent) kickDNSReconcile() {
	select {
	case a.dnsNova.reconcileKick <- struct{}{}:
	default:
	}
}

func (a *Agent) kickHostsSync() {
	select {
	case a.dnsNova.hostsKick <- struct{}{}:
	default:
	}
}

// collectDNSRuntime inspects live LAN interfaces (existing link-local IPv6
// addresses, interface indices, and global IPv6 prefixes) plus existing
// per-source filter list files. In dry-run mode it never reads host NICs.
func (a *Agent) collectDNSRuntime(cfg *config.Config) (gen.DNSNovaRuntime, map[string]int, []string) {
	rt := gen.DNSNovaRuntime{
		LinkLocals:  map[string][]string{},
		LANIPv6ByIf: map[string][]string{},
		FilterLists: a.existingBlocklistFiles(cfg),
	}
	ifindexes := map[string]int{}
	if a.sys.DryRun() {
		return rt, ifindexes, nil
	}

	v6wan := cfg.IPv6WAN()
	var missingV6 []string
	for i := range cfg.LANs {
		l := &cfg.LANs[i]
		ifname := l.IfName()
		ifc, err := net.InterfaceByName(ifname)
		if err != nil {
			if l.IPv6.Enabled && v6wan != nil && len(l.DHCP.DNS) == 0 {
				missingV6 = append(missingV6, l.Name)
			}
			continue
		}
		ifindexes[ifname] = ifc.Index
		addrs, _ := ifc.Addrs()
		for _, raw := range addrs {
			ipn, ok := raw.(*net.IPNet)
			if !ok {
				continue
			}
			pfx, err := netip.ParsePrefix(ipn.String())
			if err != nil {
				continue
			}
			addr := pfx.Addr().Unmap()
			if !addr.Is6() || addr.IsLoopback() {
				continue
			}
			if addr.IsLinkLocalUnicast() {
				rt.LinkLocals[ifname] = append(rt.LinkLocals[ifname], addr.String())
			} else {
				pfxStr := netip.PrefixFrom(addr, pfx.Bits()).Masked().String()
				rt.LANIPv6Prefixes = append(rt.LANIPv6Prefixes, pfxStr)
				rt.LANIPv6ByIf[ifname] = append(rt.LANIPv6ByIf[ifname], pfxStr)
			}
		}
		if l.IPv6.Enabled && v6wan != nil && len(l.DHCP.DNS) == 0 && len(rt.LinkLocals[ifname]) == 0 {
			missingV6 = append(missingV6, l.Name)
		}
	}
	return rt, ifindexes, missingV6
}

func (a *Agent) readDHCPLeases() []gen.DHCPLease {
	if a.sys.DryRun() {
		return nil
	}
	raw, err := a.sys.ReadFile(gen.LeaseFile)
	if err != nil {
		return nil
	}
	return gen.ParseDHCPLeases(raw, time.Now())
}

// syncHosts rebuilds /run/gatenova/hosts from the running config and active
// DHCP leases, writing it atomically only when the rendered content changed.
// Lock order is strictly a.mu -> a.dnsNova.hostsMu (matching applyLocked) so a
// concurrent Apply() can never be overwritten with a stale pre-apply config.
func (a *Agent) syncHosts() {
	leases := a.readDHCPLeases()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.running == nil {
		return
	}
	content := gen.RenderHosts(a.running, leases)
	a.dnsNova.hostsMu.Lock()
	defer a.dnsNova.hostsMu.Unlock()
	if content == a.dnsNova.lastHosts {
		return
	}
	if err := a.sys.WriteFile(gen.HostsPath, []byte(content), 0o644); err != nil {
		slog.Warn("write hosts", "err", err)
		return
	}
	a.dnsNova.lastHosts = content
}

// hostsSyncLoop coalesces DHCP lease events and updates /run/gatenova/hosts
// atomically within a fraction of a second so DNSNova's watcher picks up
// new/expired/renamed leases well within 3 seconds.
func (a *Agent) hostsSyncLoop() {
	for range a.dnsNova.hostsKick {
		time.Sleep(150 * time.Millisecond)
		// Drain any additional kicks that arrived during the debounce window.
		for {
			select {
			case <-a.dnsNova.hostsKick:
			default:
				goto syncNow
			}
		}
	syncNow:
		a.syncHosts()
	}
}

// validateDNSNovaStage writes the candidate dnsnova.toml to a staging path
// and runs `dnsnova -t -c <stage>` before touching the live config.
func (a *Agent) validateDNSNovaStage(f gen.File) error {
	if a.sys.DryRun() && a.dnsNova.probeFunc == nil {
		return nil
	}
	bin := a.dnsNova.validateBin
	if bin == "" {
		bin = "/usr/bin/dnsnova"
	}
	if !a.sys.DryRun() {
		if _, err := os.Stat(bin); err != nil {
			if found, lookErr := exec.LookPath("dnsnova"); lookErr == nil {
				bin = found
			} else {
				return fmt.Errorf("dnsnova binary not found at %s", bin)
			}
		}
	}
	stage := gen.File{Path: gen.DNSNovaStagePath, Content: f.Content, Mode: f.Mode, Group: f.Group}
	if err := a.writeFile(stage); err != nil {
		return fmt.Errorf("stage dnsnova config: %w", err)
	}
	defer func() { _ = a.sys.Remove(gen.DNSNovaStagePath) }()
	if out, err := a.sys.Run(bin, "-t", "-c", gen.DNSNovaStagePath); err != nil {
		msg := strings.TrimSpace(out)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("dnsnova config validation failed: %s", msg)
	}
	return nil
}

// verifyDNSNovaRevision confirms that the running DNSNova instance actually
// loaded revName (detecting silent SIGHUP reload rejections or startup crashes).
func (a *Agent) verifyDNSNovaRevision(revName string) error {
	if revName == "" {
		return nil
	}
	if a.sys.DryRun() && a.dnsNova.probeFunc == nil {
		return nil
	}
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		err := a.dnsNova.probe(ctx, "udp", "127.0.0.1:53", revName, gen.DNSBootCheckAddr)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("dnsnova did not serve new revision %s: %w", revName, lastErr)
}

// applyDNSNovaLocked validates, atomically publishes, reloads, and verifies a
// new dnsnova.toml. If reload or revision verification fails, it restores the
// previous dnsnova.toml symmetrically before returning an error.
func (a *Agent) applyDNSNovaLocked(old, out *gen.Output) error {
	files := out.Components["dns"]
	if len(files) == 0 {
		return nil
	}
	nextFile := files[0]

	// 1. Validate staged candidate before touching live file or running daemon.
	if err := a.validateDNSNovaStage(nextFile); err != nil {
		a.dnsNova.mu.Lock()
		a.dnsNova.lastApplyErr = err.Error()
		a.dnsNova.mu.Unlock()
		return err
	}

	// 2. Capture previous live file for symmetric rollback if reload fails.
	var prevFile *gen.File
	var prevRev string
	if old != nil && len(old.Components["dns"]) > 0 {
		f := old.Components["dns"][0]
		prevFile = &f
		prevRev = old.DNSRevName
	}

	rollbackPrev := func(cause error) error {
		a.dnsNova.mu.Lock()
		a.dnsNova.lastApplyErr = cause.Error()
		a.dnsNova.mu.Unlock()
		if prevFile == nil {
			return cause
		}
		if werr := a.writeFile(*prevFile); werr != nil {
			return fmt.Errorf("%w (rollback write failed: %v)", cause, werr)
		}
		if _, rerr := a.sys.Run("systemctl", "reload-or-restart", dnsNovaUnit); rerr != nil {
			return fmt.Errorf("%w (rollback reload failed: %v)", cause, rerr)
		}
		if prevRev != "" {
			if verr := a.verifyDNSNovaRevision(prevRev); verr != nil {
				return fmt.Errorf("%w (rollback verify failed: %v)", cause, verr)
			}
		}
		return cause
	}

	// 3. Publish atomically.
	if err := a.writeFile(nextFile); err != nil {
		return rollbackPrev(err)
	}

	// 4. Reload (or start if inactive).
	a.dnsNova.markRestarted(time.Now())
	reloadErr := func() error {
		if _, err := a.sys.Run("systemctl", "reload-or-restart", dnsNovaUnit); err != nil {
			return err
		}
		// 5. Prove the running instance loaded the new revision.
		return a.verifyDNSNovaRevision(out.DNSRevName)
	}()

	if reloadErr == nil {
		a.dnsNova.mu.Lock()
		a.dnsNova.lastApplyErr = ""
		a.dnsNova.mu.Unlock()
		return nil
	}

	// Symmetric rollback to the previous configuration.
	return rollbackPrev(reloadErr)
}

// resetDNSNova sends SIGHUP to DNSNova so it drops external upstream sockets
// tied to an old WAN route when encrypted, custom, or recursive resolution is
// active. Plain "auto" mode only talks to loopback 127.0.0.53 and needs no reset.
func (a *Agent) resetDNSNova() {
	a.mu.Lock()
	need := a.running != nil && (a.running.DNS.Upstream == config.DNSEncrypted ||
		a.running.DNS.Upstream == config.DNSCustom ||
		(a.running.DNS.Recursive != nil && a.running.DNS.Recursive.Enabled))
	a.mu.Unlock()
	if need {
		_, _ = a.sys.Run("systemctl", "kill", "--signal=SIGHUP", "--kill-whom=main", dnsNovaUnit)
	}
}

func (a *Agent) collectDNSRuntimeWithSeam(cfg *config.Config) (gen.DNSNovaRuntime, map[string]int, []string) {
	if a.dnsNova.collectRuntimeFunc != nil {
		return a.dnsNova.collectRuntimeFunc(cfg)
	}
	return a.collectDNSRuntime(cfg)
}

// observeIfIndexes records interface indices for newly seen or unchanged LANs
// and flags any interface whose index changed in pendingIfRebind without
// advancing lastIfIndex until listener recovery is verified.
func (s *dnsNovaState) observeIfIndexes(cfg *config.Config, ifindexes map[string]int, missingV6 []string) []string {
	configured := make(map[string]bool, len(cfg.LANs))
	for i := range cfg.LANs {
		configured[cfg.LANs[i].IfName()] = true
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastIfIndex == nil {
		s.lastIfIndex = map[string]int{}
	}
	if s.pendingIfRebind == nil {
		s.pendingIfRebind = map[string]bool{}
	}
	s.missingIPv6 = missingV6

	for ifname := range s.lastIfIndex {
		if !configured[ifname] {
			delete(s.lastIfIndex, ifname)
		}
	}
	for ifname := range s.pendingIfRebind {
		if !configured[ifname] {
			delete(s.pendingIfRebind, ifname)
		}
	}

	for ifname, idx := range ifindexes {
		if prev, ok := s.lastIfIndex[ifname]; ok && prev != idx {
			s.pendingIfRebind[ifname] = true
		} else if !s.pendingIfRebind[ifname] {
			s.lastIfIndex[ifname] = idx
		}
	}

	var pending []string
	for ifname := range s.pendingIfRebind {
		if _, present := ifindexes[ifname]; present {
			pending = append(pending, ifname)
		}
	}
	sort.Strings(pending)
	if len(s.pendingIfRebind) == 0 {
		s.rebindErr = ""
	}
	return pending
}

func (s *dnsNovaState) commitIfRebind(ifname string, idx int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastIfIndex == nil {
		s.lastIfIndex = map[string]int{}
	}
	s.lastIfIndex[ifname] = idx
	delete(s.pendingIfRebind, ifname)
	if len(s.pendingIfRebind) == 0 {
		s.rebindErr = ""
	}
}

func (s *dnsNovaState) setRebindError(msg string) {
	s.mu.Lock()
	s.rebindErr = msg
	s.mu.Unlock()
}

func (s *dnsNovaState) hasPendingRebind() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pendingIfRebind) > 0
}

func scopedIPv6ListenersForIf(ifname string, linkLocals map[string][]string) []string {
	lls := linkLocals[ifname]
	if len(lls) == 0 {
		return nil
	}
	sorted := slices.Clone(lls)
	sort.Strings(sorted)
	seen := map[string]bool{}
	var out []string
	for _, ipStr := range sorted {
		addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
		if err != nil || addr.Zone() != "" || !addr.Is6() || !addr.IsLinkLocalUnicast() {
			continue
		}
		target := fmt.Sprintf("[%s%%%s]:53", addr.Unmap().WithZone("").String(), ifname)
		if !seen[target] {
			seen[target] = true
			out = append(out, target)
		}
	}
	return out
}

func (a *Agent) verifyScopedIPv6Listener(addr, revName string) error {
	if a.sys.DryRun() && a.dnsNova.probeFunc == nil {
		return nil
	}
	qname := revName
	if qname == "" {
		qname = gen.DNSBootCheckName
	}
	timeout := a.dnsNova.rebindProbeTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	interval := a.dnsNova.rebindProbeInterval
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		err := a.dnsNova.probe(ctx, "udp", addr, qname, gen.DNSBootCheckAddr)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(interval)
	}
	return lastErr
}

// verifyAndCommitIfRebind directly probes every scoped IPv6 listener on the
// affected interfaces and commits each interface's new ifindex only after its
// listeners answer. Interfaces whose probes fail stay pending for retry.
func (a *Agent) verifyAndCommitIfRebind(ifnames []string, ifindexes map[string]int, linkLocals map[string][]string, revName string) bool {
	var errs []string
	for _, ifname := range ifnames {
		addrs := scopedIPv6ListenersForIf(ifname, linkLocals)
		ifOK := true
		for _, addr := range addrs {
			if err := a.verifyScopedIPv6Listener(addr, revName); err != nil {
				errs = append(errs, fmt.Sprintf("%s (%s): %v", ifname, addr, err))
				ifOK = false
				break
			}
		}
		if ifOK {
			a.dnsNova.commitIfRebind(ifname, ifindexes[ifname])
		}
	}
	if len(errs) > 0 {
		msg := strings.Join(errs, "; ")
		a.dnsNova.setRebindError(msg)
		slog.Warn("scoped IPv6 DNS listener recovery failed", "err", msg)
		return false
	}
	return true
}

// dnsReconcileLoop watches for LAN IPv6 link-local addresses appearing after
// boot, VLAN/bridge interface recreations (changed ifindex), and LAN IPv6
// prefix changes, updating dnsnova.toml or sending SIGHUP as needed without
// disturbing DNS when nothing changed.
func (a *Agent) dnsReconcileLoop() {
	if a.sys.DryRun() {
		return
	}
	// Run an initial reconciliation shortly after Start so interfaces brought up
	// by networkd get their live fe80 listeners without waiting a full cycle.
	time.Sleep(1500 * time.Millisecond)
	a.reconcileDNSOnce()

	for {
		interval := 5 * time.Second
		a.dnsNova.mu.Lock()
		if len(a.dnsNova.missingIPv6) > 0 || len(a.dnsNova.pendingIfRebind) > 0 {
			interval = 2 * time.Second
		}
		a.dnsNova.mu.Unlock()

		t := time.NewTimer(interval)
		select {
		case <-t.C:
		case <-a.dnsNova.reconcileKick:
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
		}
		a.reconcileDNSOnce()
	}
}

func (a *Agent) reconcileDNSOnce() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.running == nil || a.applied == nil {
		return
	}
	rt, ifindexes, missingV6 := a.collectDNSRuntimeWithSeam(a.running)
	files, revName := gen.RenderDNSNova(a.running, rt)
	pendingIfs := a.dnsNova.observeIfIndexes(a.running, ifindexes, missingV6)

	if !sameFiles(a.applied.Components["dns"], files) {
		nextOut := &gen.Output{
			Components: map[string][]gen.File{},
			WANs:       a.applied.WANs,
			QoS:        a.applied.QoS,
			Sysctl:     a.applied.Sysctl,
			DNSRevName: revName,
		}
		for k, v := range a.applied.Components {
			nextOut.Components[k] = v
		}
		nextOut.Components["dns"] = files
		if err := a.applyDNSNovaLocked(a.applied, nextOut); err != nil {
			slog.Warn("reconcile dnsnova", "err", err)
			if strings.Contains(err.Error(), "rollback ") {
				a.degraded = &Degraded{Since: time.Now(), Reason: "DNS reload and rollback failed: " + err.Error()}
				a.events.Add(LevelError, "DNS configuration update failed and rollback did not verify: %v", err)
			}
			return
		}
		a.applied = nextOut
		if len(pendingIfs) > 0 {
			a.verifyAndCommitIfRebind(pendingIfs, ifindexes, rt.LinkLocals, nextOut.DNSRevName)
		}
		return
	}

	if len(pendingIfs) > 0 {
		slog.Info("LAN interface recreated; sending SIGHUP to dnsnova to rebind scoped IPv6 listeners", "interfaces", pendingIfs)
		if _, err := a.sys.Run("systemctl", "kill", "--signal=SIGHUP", "--kill-whom=main", dnsNovaUnit); err != nil {
			msg := fmt.Sprintf("reload failed for %s: %v", strings.Join(pendingIfs, ", "), err)
			a.dnsNova.setRebindError(msg)
			slog.Warn("rebind scoped IPv6 DNS listeners failed", "interfaces", pendingIfs, "err", err)
			return
		}
		a.verifyAndCommitIfRebind(pendingIfs, ifindexes, rt.LinkLocals, a.applied.DNSRevName)
		return
	}
}

// encryptedInfoFromDNSNova adapts DNSNova's /api/v1/upstreams response into
// GateNova's EncryptedInfo status shape so existing UI and health checks work
// seamlessly with full parity.
func (a *Agent) encryptedInfoFromDNSNova(cfg *config.Config) *EncryptedInfo {
	if cfg.DNS.Upstream != config.DNSEncrypted {
		return nil
	}
	if a.sys.DryRun() {
		return demoEncrypted(cfg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ups, err := a.dnsNova.client.Upstreams(ctx)
	a.dnsNova.mu.Lock()
	started := a.dnsNova.restartedAt
	a.dnsNova.mu.Unlock()
	return adaptDNSNovaUpstreams(cfg, ups, err, started, time.Now())
}

func adaptDNSNovaUpstreams(cfg *config.Config, ups []dnsnovaUpstream, err error, started, now time.Time) *EncryptedInfo {
	want := cfg.DNS.EncryptedServers()
	if doq := cfg.DNS.DoQServers(); len(doq) > 0 {
		want = doq
	}
	info := &EncryptedInfo{
		Fallback: cfg.DNS.Encrypted.Fallback,
		Servers:  make([]dnsproxy.ServerStatus, len(want)),
	}
	byAddr := map[string]dnsnovaUpstream{}
	var fallbackAnswers uint64
	fallbackHealthy := false
	fallbackFailing := false
	for _, u := range ups {
		if u.Role == "fallback" {
			if u.Queries >= u.Errors {
				fallbackAnswers += u.Queries - u.Errors
			}
			if u.Healthy {
				fallbackHealthy = true
			} else if !u.Idle {
				fallbackFailing = true
			}
			continue
		}
		byAddr[u.Address] = u
	}

	if err != nil {
		for i, s := range want {
			info.Servers[i] = dnsproxy.ServerStatus{Proto: s.Proto, Host: s.Host, Addr: s.Addr, Port: s.Port, Path: s.Path, State: "unknown"}
		}
		if now.Sub(started) < 15*time.Second {
			info.State, info.Message = "starting", "Starting the DNS resolver"
		} else {
			info.State, info.Message = "down", "The DNS resolver is not answering"
		}
		return info
	}

	okCount, failCount := 0, 0
	var lastErr string
	for i, s := range want {
		spec := gen.FormatDNSNovaUpstream(s)
		st := dnsproxy.ServerStatus{
			Proto: s.Proto, Host: s.Host, Addr: s.Addr, Port: s.Port, Path: s.Path,
			State: "unknown",
		}
		if u, found := byAddr[spec]; found {
			st.LatencyMs = round1(u.LatencyMS)
			if u.Queries >= u.Errors {
				st.Answers = u.Queries - u.Errors
			}
			st.Errors = u.Errors
			st.LastOK = u.LastOK
			info.Encrypted += st.Answers
			switch {
			case u.Healthy:
				st.State = "ok"
				okCount++
			case u.Idle:
				st.State = "unknown"
			default:
				st.State = "failing"
				failCount++
				if lastErr == "" {
					lastErr = "upstream not answering"
				}
			}
		}
		info.Servers[i] = st
	}
	info.Clear = fallbackAnswers

	switch {
	case okCount > 0:
		info.State = "ok"
	case failCount == 0 && now.Sub(started) < 15*time.Second:
		info.State, info.Message = "starting", "Starting the DNS resolver"
	case failCount == 0:
		info.State = "ok"
	case cfg.DNS.Encrypted.Fallback && (fallbackHealthy || fallbackAnswers > 0 || !fallbackFailing):
		info.State = "fallback"
		info.Message = "No encrypted server is answering; using your ISP's DNS servers, unencrypted"
	default:
		info.State = "down"
		if lastErr != "" {
			info.Message = "No encrypted server is answering (" + lastErr + ")"
		} else {
			info.Message = "No encrypted server is answering"
		}
	}
	return info
}

// dnsNovaHealthCheck reports non-encrypted DNS resolver outages or pending
// IPv6 link-local listeners so they surface clearly on the dashboard.
func (a *Agent) dnsNovaHealthCheck(cfg *config.Config) *HealthCheck {
	if a.sys.DryRun() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	st, err := a.dnsNova.client.Status(ctx)
	if err != nil {
		a.dnsNova.mu.Lock()
		started := a.dnsNova.restartedAt
		lastErr := a.dnsNova.lastApplyErr
		a.dnsNova.mu.Unlock()
		if time.Since(started) < 15*time.Second {
			return nil
		}
		detail := "The local DNS resolver is not responding"
		if lastErr != "" {
			detail = lastErr
		}
		return &HealthCheck{
			ID:     "dns",
			Level:  HealthCritical,
			Title:  "DNS resolver is not answering",
			Detail: detail,
			Page:   "/services/dns",
		}
	}
	if !st.ServesDNS {
		return &HealthCheck{
			ID:     "dns",
			Level:  HealthCritical,
			Title:  "DNS resolver is not serving queries",
			Detail: "No DNS listeners are active",
			Page:   "/services/dns",
		}
	}
	a.dnsNova.mu.Lock()
	missing := slices.Clone(a.dnsNova.missingIPv6)
	rebindErr := a.dnsNova.rebindErr
	pendingCount := len(a.dnsNova.pendingIfRebind)
	a.dnsNova.mu.Unlock()
	if pendingCount > 0 && rebindErr != "" {
		return &HealthCheck{
			ID:     "dns-ipv6-rebind",
			Level:  HealthWarning,
			Title:  "IPv6 DNS listener recovery pending",
			Detail: rebindErr,
			Page:   "/services/dns",
		}
	}
	if len(missing) > 0 && time.Since(a.bootTime) > 20*time.Second {
		return &HealthCheck{
			ID:     "dns-ipv6",
			Level:  HealthWarning,
			Title:  "IPv6 DNS listener pending",
			Detail: "Waiting for link-local address on " + strings.Join(missing, ", "),
			Page:   "/services/dns",
		}
	}
	return nil
}

// RecursiveInfo summarizes live recursive resolver status for /v1/status.
type RecursiveInfo struct {
	Enabled     bool    `json:"enabled"`
	DNSSEC      bool    `json:"dnssec"`
	Fallback    bool    `json:"fallback"`
	Healthy     bool    `json:"healthy"`
	Queries     int64   `json:"queries"`
	Secure      int64   `json:"secure"`
	Insecure    int64   `json:"insecure"`
	Bogus       int64   `json:"bogus"`
	Fallbacks   int64   `json:"fallbacks"`
	Intercepted bool    `json:"intercepted,omitempty"`
	P50Ms       float64 `json:"p50_ms"`
	P95Ms       float64 `json:"p95_ms"`
}

func (a *Agent) recursiveInfo(cfg *config.Config) *RecursiveInfo {
	if cfg.DNS.Recursive == nil || !cfg.DNS.Recursive.Enabled {
		return nil
	}
	info := &RecursiveInfo{
		Enabled:  true,
		DNSSEC:   cfg.DNS.DNSSEC,
		Fallback: cfg.DNS.Recursive.Fallback,
		Healthy:  true,
	}
	if a.sys.DryRun() {
		info.Queries = 4210
		info.Secure = 812
		info.Insecure = 3396
		info.Bogus = 2
		info.P50Ms = 18.4
		info.P95Ms = 64.2
		return info
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if st, err := a.dnsNova.client.Status(ctx); err == nil {
		r := st.Recursion
		info.Healthy = r.Healthy
		info.Queries = r.Queries
		info.Secure = r.Secure
		info.Insecure = r.Insecure
		info.Bogus = r.Bogus
		info.Fallbacks = r.Fallbacks
		info.Intercepted = r.Intercepted
		info.P50Ms = round1(r.LookupP50MS)
		info.P95Ms = round1(r.LookupP95MS)
	} else {
		info.Healthy = false
	}
	return info
}

// DNSFilterWhy checks whether name would be blocked or allowed by the active
// DNS filter lists and custom rules.
func (a *Agent) DNSFilterWhy(name string) (*DNSFilterWhy, error) {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if !validHost(name) || strings.Contains(name, ":") {
		return nil, fmt.Errorf("Enter a valid domain name")
	}
	a.mu.Lock()
	cfg := a.running.Clone()
	a.mu.Unlock()
	if !cfg.DNS.Filter.Enabled {
		return &DNSFilterWhy{Enabled: false, Blocked: false, BlockedBy: []string{}, AllowedBy: []string{}}, nil
	}
	if a.sys.DryRun() {
		out := &DNSFilterWhy{Enabled: true, BlockedBy: []string{}, AllowedBy: []string{}}
		for _, d := range cfg.DNS.Filter.AllowedDomains {
			if name == d || strings.HasSuffix(name, "."+d) {
				out.AllowedBy = append(out.AllowedBy, "filter.allow")
				return out, nil
			}
		}
		for _, d := range cfg.DNS.Filter.BlockedDomains {
			if name == d || strings.HasSuffix(name, "."+d) {
				out.Blocked = true
				out.BlockedBy = append(out.BlockedBy, "filter.block")
				return out, nil
			}
		}
		if strings.Contains(name, "ads.") || strings.Contains(name, "track") {
			out.Blocked = true
			out.BlockedBy = append(out.BlockedBy, "ShieldNova")
		}
		return out, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return a.dnsNova.client.FilterWhy(ctx, name)
}

// DNSNOD returns the informational list of newly observed domains (in RAM only).
func (a *Agent) DNSNOD() (*DNSNODStatus, error) {
	a.mu.Lock()
	on := a.running != nil && a.running.DNS.NOD != nil && a.running.DNS.NOD.Enabled
	a.mu.Unlock()
	if !on {
		return &DNSNODStatus{On: false, Domains: []DNSNODEntry{}}, nil
	}
	if a.sys.DryRun() {
		now := time.Now()
		res := &DNSNODStatus{
			On: true,
			Domains: []DNSNODEntry{
				{Time: now.Add(-4 * time.Minute), Domain: "telemetry.newapp.example", Name: "cdn.telemetry.newapp.example", Client: "192.168.1.x", Type: "A"},
				{Time: now.Add(-19 * time.Minute), Domain: "freshservice.example", Name: "api.freshservice.example", Client: "192.168.1.x", Type: "HTTPS"},
			},
		}
		res.State.Total = 2
		res.State.Since = now.Add(-2 * time.Hour)
		return res, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return a.dnsNova.client.NOD(ctx)
}

// DNSQueryLog returns the current ephemeral in-memory DNS query capture.
func (a *Agent) DNSQueryLog(limit int, query string) (*DNSQueryLogResponse, error) {
	if a.sys.DryRun() {
		a.dnsNova.mu.Lock()
		ql := a.dnsNova.dryQL
		a.dnsNova.mu.Unlock()
		if ql == nil {
			return &DNSQueryLogResponse{Entries: []DNSQueryLogEntry{}}, nil
		}
		out := *ql
		if time.Now().After(out.State.Until) && out.State.On {
			out.State.On = false
			out.State.Stopped = out.State.Until
		}
		if query != "" {
			q := strings.ToLower(query)
			var filtered []DNSQueryLogEntry
			for _, e := range out.Entries {
				if strings.Contains(strings.ToLower(e.Name), q) || strings.Contains(strings.ToLower(e.Client), q) {
					filtered = append(filtered, e)
				}
			}
			out.Entries = filtered
		}
		if out.Entries == nil {
			out.Entries = []DNSQueryLogEntry{}
		}
		return &out, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return a.dnsNova.client.QueryLog(ctx, limit, query)
}

// StartDNSQueryLog starts a time-limited, RAM-only query capture in DNSNova.
func (a *Agent) StartDNSQueryLog(minutes int, fullIP bool, who string) (*DNSQueryLogResponse, error) {
	switch minutes {
	case 15, 60, 360, 1440:
	default:
		return nil, fmt.Errorf("Choose a duration of 15 minutes, 1 hour, 6 hours, or 24 hours")
	}
	if a.sys.DryRun() {
		now := time.Now()
		ql := &DNSQueryLogResponse{
			Entries: []DNSQueryLogEntry{
				{Time: now.Add(-2 * time.Second), Client: map[bool]string{true: "192.168.1.103", false: "192.168.1.x"}[fullIP], Proto: "udp", Name: "example.com", Type: "A", Rcode: "NOERROR", Source: "cache", MS: 0.4},
				{Time: now.Add(-5 * time.Second), Client: map[bool]string{true: "192.168.1.106", false: "192.168.1.x"}[fullIP], Proto: "udp", Name: "ads.tracker.example", Type: "HTTPS", Rcode: "NXDOMAIN", Source: "blocked", MS: 0.2, Filtered: true},
			},
		}
		ql.State.On = true
		ql.State.Until = now.Add(time.Duration(minutes) * time.Minute)
		ql.State.FullIP = fullIP
		ql.State.Count = len(ql.Entries)
		a.dnsNova.mu.Lock()
		a.dnsNova.dryQL = ql
		a.dnsNova.mu.Unlock()
		a.events.Add(LevelInfo, "DNS query log started for %d min%s", minutes, by(who))
		return ql, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res, err := a.dnsNova.client.StartQueryLog(ctx, minutes, fullIP)
	if err != nil {
		return nil, err
	}
	a.events.Add(LevelInfo, "DNS query log started for %d min%s", minutes, by(who))
	return res, nil
}

// StopDNSQueryLog stops live capture and clears all captured queries from RAM.
func (a *Agent) StopDNSQueryLog(who string) error {
	if a.sys.DryRun() {
		a.dnsNova.mu.Lock()
		a.dnsNova.dryQL = nil
		a.dnsNova.mu.Unlock()
		a.events.Add(LevelInfo, "DNS query log stopped and cleared%s", by(who))
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := a.dnsNova.client.StopQueryLog(ctx); err != nil {
		return err
	}
	a.events.Add(LevelInfo, "DNS query log stopped and cleared%s", by(who))
	return nil
}

// ClearDNSCache flushes DNSNova's in-memory answer cache.
func (a *Agent) ClearDNSCache(who string) error {
	if a.sys.DryRun() {
		a.events.Add(LevelInfo, "DNS cache cleared%s", by(who))
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := a.dnsNova.client.ClearCache(ctx); err != nil {
		return err
	}
	a.events.Add(LevelInfo, "DNS cache cleared%s", by(who))
	return nil
}
