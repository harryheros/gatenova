package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

func TestDNSNovaStageValidationRejectsBeforePublish(t *testing.T) {
	a, f := newFaulty(t)
	origBytes, err := f.ReadFile(gen.DNSNovaPath)
	if err != nil {
		t.Fatal(err)
	}
	a.dnsNova.probeFunc = func(context.Context, string, string, string, string) error { return nil }
	// Fail dnsnova -t only when the staged config contains the bad upstream,
	// so rollback validation of the valid previous config succeeds cleanly.
	a.sys = &stageValidatorFaulty{faulty: f, rejectSubstr: "9.9.9.9"}

	c := a.State().Candidate.Clone()
	c.DNS.Upstream = config.DNSCustom
	c.DNS.Servers = []string{"9.9.9.9"}
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err == nil {
		t.Fatal("apply succeeded despite dnsnova -t failure")
	}
	if a.State().Degraded != nil {
		t.Fatalf("clean stage-validation rejection should not mark router degraded: %+v", a.State().Degraded)
	}

	// Live config must be untouched and staging file removed.
	gotBytes, err := f.ReadFile(gen.DNSNovaPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != string(origBytes) {
		t.Fatalf("live dnsnova.toml was modified after failed stage validation")
	}
	if _, err := os.Stat(f.path(gen.DNSNovaStagePath)); !os.IsNotExist(err) {
		t.Fatalf("staging file was not cleaned up")
	}
}

type stageValidatorFaulty struct {
	*faulty
	rejectSubstr string
}

func (s *stageValidatorFaulty) Run(name string, args ...string) (string, error) {
	if name == "/usr/bin/dnsnova" && len(args) >= 3 && args[0] == "-t" {
		if b, err := s.ReadFile(args[2]); err == nil && strings.Contains(string(b), s.rejectSubstr) {
			return "invalid staged config", errors.New("exit status 1")
		}
	}
	return s.faulty.Run(name, args...)
}

func TestDNSNovaFailedRevisionVerifyRollsBackSymmetrically(t *testing.T) {
	a, f := newFaulty(t)
	origBytes, err := f.ReadFile(gen.DNSNovaPath)
	if err != nil {
		t.Fatal(err)
	}
	origRev := a.applied.DNSRevName
	if origRev == "" {
		t.Fatal("boot did not record initial DNSRevName")
	}

	// Simulate dnsnova -t passing and systemctl returning 0, while the running
	// daemon silently rejected the SIGHUP reload and still serves only origRev.
	a.dnsNova.probeFunc = func(_ context.Context, _, _, fqdn, _ string) error {
		if fqdn == origRev {
			return nil
		}
		return errors.New("NXDOMAIN")
	}

	c := a.State().Candidate.Clone()
	c.DNS.Upstream = config.DNSCustom
	c.DNS.Servers = []string{"9.9.9.9"}
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err == nil {
		t.Fatal("apply succeeded although dnsnova did not serve the new revision")
	}

	gotBytes, err := f.ReadFile(gen.DNSNovaPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != string(origBytes) {
		t.Fatalf("failed revision verification did not restore previous dnsnova.toml")
	}
	if a.State().Running.DNS.Upstream != config.DNSAuto {
		t.Fatalf("running config was mutated on failed DNS reload")
	}
}

func TestAdaptDNSNovaUpstreams(t *testing.T) {
	cfg := config.Default([]string{"eth0", "eth1"})
	cfg.DNS.Upstream = config.DNSEncrypted
	cfg.DNS.Encrypted = config.EncryptedDNS{Provider: config.EncCloudflare, Protocol: "dot", Fallback: false}
	now := time.Now()
	started := now.Add(-time.Minute)

	s0 := gen.FormatDNSNovaUpstream(cfg.DNS.EncryptedServers()[0])
	s1 := gen.FormatDNSNovaUpstream(cfg.DNS.EncryptedServers()[1])

	// 1. Socket unreachable shortly after start -> starting.
	st := adaptDNSNovaUpstreams(cfg, nil, errors.New("connect: no such file"), now.Add(-3*time.Second), now)
	if st.State != "starting" {
		t.Fatalf("just started: got %s, want starting", st.State)
	}
	// 2. Socket unreachable after grace window -> down.
	st = adaptDNSNovaUpstreams(cfg, nil, errors.New("connect: no such file"), started, now)
	if st.State != "down" {
		t.Fatalf("down: got %s, want down", st.State)
	}
	// 3. One healthy, one failing -> ok.
	st = adaptDNSNovaUpstreams(cfg, []dnsnovaUpstream{
		{Address: s0, Role: "primary", Healthy: true, LatencyMS: 12.4, Queries: 100, Errors: 2, LastOK: now},
		{Address: s1, Role: "primary", Healthy: false, Queries: 5, Errors: 5},
	}, nil, started, now)
	if st.State != "ok" || st.Encrypted != 98 || st.Servers[0].State != "ok" || st.Servers[1].State != "failing" {
		t.Fatalf("mixed: %+v", st)
	}
	// 4. All primary failing, no fallback -> down.
	st = adaptDNSNovaUpstreams(cfg, []dnsnovaUpstream{
		{Address: s0, Role: "primary", Healthy: false, Queries: 5, Errors: 5},
		{Address: s1, Role: "primary", Healthy: false, Queries: 5, Errors: 5},
	}, nil, started, now)
	if st.State != "down" {
		t.Fatalf("all failing: got %s, want down", st.State)
	}
	// 5. All primary failing, fallback enabled -> fallback.
	fbCfg := cfg.Clone()
	fbCfg.DNS.Encrypted.Fallback = true
	st = adaptDNSNovaUpstreams(fbCfg, []dnsnovaUpstream{
		{Address: s0, Role: "primary", Healthy: false, Queries: 5, Errors: 5},
		{Address: s1, Role: "primary", Healthy: false, Queries: 5, Errors: 5},
		{Address: "udp://127.0.0.53:53", Role: "fallback", Healthy: true, Queries: 12, Errors: 0},
	}, nil, started, now)
	if st.State != "fallback" || st.Clear != 12 {
		t.Fatalf("fallback: %+v", st)
	}
}

func TestBlocklistPerSourceFilesAndColdBootRestore(t *testing.T) {
	d := &Dry{Root: t.TempDir()}
	a := New(liveDry{d}, "test")
	cfg := config.Default([]string{"eth0", "eth1"})
	cfg.DNS.Filter = config.DNSFilter{Enabled: true, Malware: true, Ads: true}
	a.running = cfg

	// Seed persistent per-source cache as if saved before a reboot.
	malURL := builtinBlocklists["malware"][0][0]
	adURL := builtinBlocklists["ads"][0][0]
	rawCache := `{"` + malURL + `":["evil.example"],"` + adURL + `":["ad.example"]}`
	if err := d.WriteFile(blocklistCachePath, []byte(rawCache), 0o644); err != nil {
		t.Fatal(err)
	}

	a.syncBlocklistOnBoot()
	files := a.existingBlocklistFiles(cfg)
	if len(files) != 2 {
		t.Fatalf("expected 2 per-source list files after cold-boot restore, got %v", files)
	}

	// Disabling Ads drops Ads's file from existingBlocklistFiles so DNSNova
	// removes it cleanly without tripping its per-source shrink guard.
	cfg.DNS.Filter.Ads = false
	files = a.existingBlocklistFiles(cfg)
	if len(files) != 1 || files[0] != blocklistSourcePath(malURL) {
		t.Fatalf("expected only malware file after disabling ads, got %v", files)
	}
}

func TestProbeLocalDNSWireFormat(t *testing.T) {
	query, txid, err := buildDNSAQuery(gen.DNSBootCheckName)
	if err != nil {
		t.Fatal(err)
	}
	// Construct a synthetic valid response with a compression pointer answer.
	resp := make([]byte, len(query))
	copy(resp, query)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR=1, RD=1, RA=1, NOERROR
	binary.BigEndian.PutUint16(resp[6:8], 1)      // ANCOUNT=1
	resp = append(resp, 0xc0, 0x0c)               // pointer to QNAME at offset 12
	resp = binary.BigEndian.AppendUint16(resp, 1) // TYPE=A
	resp = binary.BigEndian.AppendUint16(resp, 1) // CLASS=IN
	resp = binary.BigEndian.AppendUint32(resp, 60)
	resp = binary.BigEndian.AppendUint16(resp, 4)
	resp = append(resp, 127, 0, 0, 2)

	if err := verifyDNSAResponse(resp, txid, [4]byte{127, 0, 0, 2}); err != nil {
		t.Fatalf("valid response rejected: %v", err)
	}
	if err := verifyDNSAResponse(resp, txid, [4]byte{127, 0, 0, 3}); err == nil {
		t.Fatal("wrong IP accepted")
	}
	if err := verifyDNSAResponse(resp, txid^1, [4]byte{127, 0, 0, 2}); err == nil {
		t.Fatal("wrong TXID accepted")
	}
	// Flip RCODE to NXDOMAIN (3).
	nxd := append([]byte(nil), resp...)
	binary.BigEndian.PutUint16(nxd[2:4], 0x8183)
	if err := verifyDNSAResponse(nxd, txid, [4]byte{127, 0, 0, 2}); err == nil {
		t.Fatal("NXDOMAIN accepted")
	}
}

func TestProbeLocalDNSLoopbackUDPAndTCP(t *testing.T) {
	// Start mock UDP + TCP responders on loopback (skips if sandbox blocks loopback).
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback UDP unavailable: %v", err)
	}
	defer udpConn.Close()
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback TCP unavailable: %v", err)
	}
	defer tcpLn.Close()

	makeReply := func(q []byte) []byte {
		r := append([]byte(nil), q...)
		binary.BigEndian.PutUint16(r[2:4], 0x8180)
		binary.BigEndian.PutUint16(r[6:8], 1)
		r = append(r, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 2)
		return r
	}
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpConn.WriteTo(makeReply(buf[:n]), addr)
		}
	}()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lb [2]byte
				if _, err := c.Read(lb[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lb[:]))
				q := make([]byte, n)
				if _, err := c.Read(q); err != nil {
					return
				}
				r := makeReply(q)
				framed := make([]byte, 2+len(r))
				binary.BigEndian.PutUint16(framed[:2], uint16(len(r)))
				copy(framed[2:], r)
				_, _ = c.Write(framed)
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := ProbeLocalDNS(ctx, "udp", udpConn.LocalAddr().String(), gen.DNSBootCheckName, gen.DNSBootCheckAddr); err != nil {
		t.Fatalf("UDP probe failed: %v", err)
	}
	if err := ProbeLocalDNS(ctx, "tcp", tcpLn.Addr().String(), gen.DNSBootCheckName, gen.DNSBootCheckAddr); err != nil {
		t.Fatalf("TCP probe failed: %v", err)
	}
	if err := ProbeLocalDNS(ctx, "udp", udpConn.LocalAddr().String(), gen.DNSBootCheckName, "127.0.0.99"); err == nil {
		t.Fatal("expected mismatch error for wrong IP")
	}
}

func TestDNSNovaUnchangedApplyDoesNotReloadDNS(t *testing.T) {
	a, d := newDry(t)
	d.mu.Lock()
	d.Log = nil
	d.mu.Unlock()

	// Change a firewall rule only (unrelated to DNS).
	c := a.State().Candidate.Clone()
	c.Firewall.Rules = append(c.Firewall.Rules, config.Rule{
		ID: "r-unrelated", Interface: "lan", Enabled: true,
		Action: config.ActPass, Protocol: "tcp", Source: "any", Destination: "any", DestPort: "8080",
	})
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	res, err := a.Apply()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Reloaded {
		if r == "dns" || r == "dhcp" {
			t.Fatalf("unrelated firewall change reloaded %q: %v", r, res.Reloaded)
		}
	}
	if strings.Contains(strings.Join(dryLog(d), "\n"), dnsNovaUnit) {
		t.Fatalf("unrelated firewall change touched %s:\n%s", dnsNovaUnit, strings.Join(dryLog(d), "\n"))
	}
}

func TestHAMixedVersionPausesSync(t *testing.T) {
	a, d := newDry(t)
	a.sys = liveDry{d}
	a.running.HA = config.HA{
		Enabled: true, Role: config.HARolePrimary, SyncInterface: "lan",
		PeerAddress: "192.168.1.2", SyncPort: 9443,
		SharedSecret: "0123456789abcdef0123456789abcdef",
		VirtualIPs:   []config.HAVirtualIP{{Interface: "lan", Address: "192.168.1.254/24"}},
	}
	a.running.Normalize()

	// Legacy v1.4.1 standby heartbeat has no dns-v2 feature advertisement.
	legacyPeer := haEnvelope{
		Timestamp:  time.Now().Unix(),
		NodeName:   "gw-standby",
		Role:       config.HARoleStandby,
		VRRPState:  "backup",
		ConfigHash: haSyncHash(a.running),
		Addresses:  map[string]string{"LAN lan": "192.168.1.2/24"},
	}
	a.ha.mu.Lock()
	a.ha.peerReachable = true
	a.ha.peerHash = legacyPeer.ConfigHash
	a.ha.checkPeerVersion(a.running, legacyPeer)
	a.ha.checkPeerAddresses(a.running, legacyPeer)
	a.ha.mu.Unlock()

	st := a.HAStatus()
	if !st.SyncPaused || st.InSync || st.LastError != haVersionPause || strings.Contains(strings.ToLower(st.LastError), "standby") {
		t.Fatalf("mixed-version primary must pause sync with role-independent message: %+v", st)
	}
	if _, err := a.PushHASync(); err == nil || err.Error() != haVersionPause {
		t.Fatalf("manual PushHASync must refuse mixed-version peer, got %v", err)
	}

	// Once standby upgrades and advertises dns-v2, pause clears cleanly.
	upgradedPeer := legacyPeer
	upgradedPeer.Version = "2.0.0"
	upgradedPeer.Features = []string{haFeatureDNSV2}
	a.ha.mu.Lock()
	a.ha.checkPeerVersion(a.running, upgradedPeer)
	a.ha.mu.Unlock()

	st = a.HAStatus()
	if st.SyncPaused || !st.InSync || st.LastError != "" || st.PeerVersion != "2.0.0" {
		t.Fatalf("upgraded standby should clear sync pause: %+v", st)
	}

	// Standby-first upgrade: Standby is on 2.0.0 while Primary is still on 1.4.1.
	// The 2.0.0 standby must report the role-independent message (never telling
	// the admin to upgrade the standby again).
	a.running.HA.Role = config.HARoleStandby
	legacyPrimary := haEnvelope{
		Timestamp:  time.Now().Unix(),
		NodeName:   "gw-primary",
		Role:       config.HARolePrimary,
		VRRPState:  "master",
		ConfigHash: haSyncHash(a.running),
		Addresses:  map[string]string{"LAN lan": "192.168.1.1/24"},
	}
	a.ha.mu.Lock()
	a.ha.peerReachable = true
	a.ha.peerHash = legacyPrimary.ConfigHash
	a.ha.checkPeerVersion(a.running, legacyPrimary)
	a.ha.mu.Unlock()

	st = a.HAStatus()
	if !st.SyncPaused || st.InSync || st.LastError != haVersionPause || strings.Contains(strings.ToLower(st.LastError), "standby") {
		t.Fatalf("standby on 2.0.0 with legacy primary must show role-independent pause notice: %+v", st)
	}
}

func TestDNSV2DryRunEndpoints(t *testing.T) {
	a, _ := newDry(t)
	c := a.State().Candidate.Clone()
	c.DNS.Filter = config.DNSFilter{
		Enabled:        true,
		Malware:        true,
		BlockedDomains: []string{"blocked.example.com"},
		AllowedDomains: []string{"allowed.example.com"},
	}
	c.DNS.NOD = &config.NODConfig{Enabled: true}
	c.DNS.Recursive = &config.RecursiveDNS{Enabled: true, QNameMinimisation: true, IPv6: true, Fallback: true}
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}

	why, err := a.DNSFilterWhy("sub.blocked.example.com")
	if err != nil || !why.Enabled || !why.Blocked || len(why.BlockedBy) == 0 {
		t.Fatalf("filter why blocked: %+v %v", why, err)
	}
	why, err = a.DNSFilterWhy("allowed.example.com")
	if err != nil || why.Blocked || len(why.AllowedBy) == 0 {
		t.Fatalf("filter why allowed: %+v %v", why, err)
	}

	nod, err := a.DNSNOD()
	if err != nil || !nod.On || len(nod.Domains) == 0 {
		t.Fatalf("NOD: %+v %v", nod, err)
	}

	if _, err := a.StartDNSQueryLog(99, false, "admin"); err == nil {
		t.Fatal("invalid query log duration accepted")
	}
	ql, err := a.StartDNSQueryLog(15, false, "admin")
	if err != nil || !ql.State.On || len(ql.Entries) == 0 {
		t.Fatalf("start querylog: %+v %v", ql, err)
	}
	if err := a.StopDNSQueryLog("admin"); err != nil {
		t.Fatal(err)
	}
	ql, err = a.DNSQueryLog(100, "")
	if err != nil || ql.State.On || len(ql.Entries) != 0 {
		t.Fatalf("stopped querylog not cleared: %+v %v", ql, err)
	}
	if err := a.ClearDNSCache("admin"); err != nil {
		t.Fatal(err)
	}
	if st := a.Status().DNS; st.Recursive == nil || !st.Recursive.Enabled || !st.NOD {
		t.Fatalf("status missing v2 DNS info: %+v", st)
	}
}

type sighupFaulty struct {
	*faulty
	failSIGHUP bool
	sighupHits int
}

func (s *sighupFaulty) Run(name string, args ...string) (string, error) {
	if name == "systemctl" && len(args) >= 4 && args[0] == "kill" && args[1] == "--signal=SIGHUP" {
		s.sighupHits++
		if s.failSIGHUP {
			return "Failed to kill unit", errors.New("exit status 1")
		}
		return "", nil
	}
	return s.faulty.Run(name, args...)
}

func TestDNSNovaIPv6RebindFailureRetriesAndVerifiesScopedListener(t *testing.T) {
	a, f := newFaulty(t)
	sf := &sighupFaulty{faulty: f}
	a.sys = sf
	a.dnsNova.rebindProbeTimeout = 30 * time.Millisecond
	a.dnsNova.rebindProbeInterval = 5 * time.Millisecond

	lanIf := a.running.LANs[0].IfName()
	wantAddr := "[fe80::1%" + lanIf + "]:53"
	curIdx := 5
	a.dnsNova.collectRuntimeFunc = func(cfg *config.Config) (gen.DNSNovaRuntime, map[string]int, []string) {
		return gen.DNSNovaRuntime{
			LinkLocals:  map[string][]string{lanIf: {"fe80::1"}},
			LANIPv6ByIf: map[string][]string{},
		}, map[string]int{lanIf: curIdx}, nil
	}
	a.dnsNova.probeFunc = func(context.Context, string, string, string, string) error { return nil }
	if err := a.Boot(); err != nil {
		t.Fatal(err)
	}

	// Interface is recreated with the same fe80::1 address and a new ifindex.
	curIdx = 9

	// 1. SIGHUP fails: lastIfIndex must NOT advance and pending recovery must remain.
	sf.failSIGHUP = true
	a.reconcileDNSOnce()
	if sf.sighupHits != 1 {
		t.Fatalf("expected 1 SIGHUP attempt, got %d", sf.sighupHits)
	}
	a.dnsNova.mu.Lock()
	if a.dnsNova.lastIfIndex[lanIf] != 5 || !a.dnsNova.pendingIfRebind[lanIf] || a.dnsNova.rebindErr == "" {
		t.Fatalf("failed SIGHUP must keep old ifindex and pending rebind: idx=%v pending=%v err=%q",
			a.dnsNova.lastIfIndex, a.dnsNova.pendingIfRebind, a.dnsNova.rebindErr)
	}
	a.dnsNova.mu.Unlock()

	// 2. SIGHUP succeeds, but direct probe to [fe80::1%<lanIf>]:53 fails: still must NOT commit.
	sf.failSIGHUP = false
	var probedAddrs []string
	probeOK := false
	a.dnsNova.probeFunc = func(_ context.Context, network, addr, fqdn, expectIP string) error {
		probedAddrs = append(probedAddrs, addr)
		if !probeOK {
			return errors.New("cannot assign requested address")
		}
		if network != "udp" || expectIP != gen.DNSBootCheckAddr || fqdn != a.applied.DNSRevName {
			return errors.New("unexpected probe parameters")
		}
		return nil
	}
	a.reconcileDNSOnce()
	if sf.sighupHits != 2 {
		t.Fatalf("expected 2nd SIGHUP attempt, got %d", sf.sighupHits)
	}
	if len(probedAddrs) == 0 || probedAddrs[0] != wantAddr {
		t.Fatalf("expected direct probe to %s, got %v", wantAddr, probedAddrs)
	}
	a.dnsNova.mu.Lock()
	if a.dnsNova.lastIfIndex[lanIf] != 5 || !a.dnsNova.pendingIfRebind[lanIf] || a.dnsNova.rebindErr == "" {
		t.Fatalf("failed IPv6 probe must keep old ifindex and pending rebind: idx=%v pending=%v err=%q",
			a.dnsNova.lastIfIndex, a.dnsNova.pendingIfRebind, a.dnsNova.rebindErr)
	}
	a.dnsNova.mu.Unlock()

	// 3. Probe now succeeds: next reconcile sends SIGHUP, verifies [fe80::1%<lanIf>]:53, and commits idx=9.
	probeOK = true
	a.reconcileDNSOnce()
	if sf.sighupHits != 3 {
		t.Fatalf("expected 3rd SIGHUP attempt, got %d", sf.sighupHits)
	}
	a.dnsNova.mu.Lock()
	if a.dnsNova.lastIfIndex[lanIf] != 9 || len(a.dnsNova.pendingIfRebind) != 0 || a.dnsNova.rebindErr != "" {
		t.Fatalf("successful recovery must commit new ifindex and clear pending: idx=%v pending=%v err=%q",
			a.dnsNova.lastIfIndex, a.dnsNova.pendingIfRebind, a.dnsNova.rebindErr)
	}
	a.dnsNova.mu.Unlock()
}

func TestDNSNovaUnrelatedApplyPreservesPendingIPv6Rebind(t *testing.T) {
	a, f := newFaulty(t)
	sf := &sighupFaulty{faulty: f}
	a.sys = sf
	a.dnsNova.rebindProbeTimeout = 30 * time.Millisecond
	a.dnsNova.rebindProbeInterval = 5 * time.Millisecond

	lanIf := a.running.LANs[0].IfName()
	wantAddr := "[fe80::1%" + lanIf + "]:53"
	curIdx := 5
	a.dnsNova.collectRuntimeFunc = func(cfg *config.Config) (gen.DNSNovaRuntime, map[string]int, []string) {
		return gen.DNSNovaRuntime{
			LinkLocals:  map[string][]string{lanIf: {"fe80::1"}},
			LANIPv6ByIf: map[string][]string{},
		}, map[string]int{lanIf: curIdx}, nil
	}
	var probed []string
	a.dnsNova.probeFunc = func(_ context.Context, _, addr, _, _ string) error {
		probed = append(probed, addr)
		return nil
	}
	if err := a.Boot(); err != nil {
		t.Fatal(err)
	}

	// Recreate LAN interface with new ifindex, then run an unrelated firewall apply before reconcile runs.
	curIdx = 11
	c := a.State().Candidate.Clone()
	c.Firewall.Rules = append(c.Firewall.Rules, config.Rule{
		ID: "r-fw-only", Interface: "lan", Enabled: true,
		Action: config.ActPass, Protocol: "tcp", Source: "any", Destination: "any", DestPort: "8443",
	})
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}

	// Unrelated apply must NOT silently advance lastIfIndex; it must retain pending recovery.
	a.dnsNova.mu.Lock()
	if a.dnsNova.lastIfIndex[lanIf] != 5 || !a.dnsNova.pendingIfRebind[lanIf] {
		t.Fatalf("unrelated apply overwrote ifindex change: idx=%v pending=%v",
			a.dnsNova.lastIfIndex, a.dnsNova.pendingIfRebind)
	}
	a.dnsNova.mu.Unlock()

	// Next reconcile must still see pending recovery, send SIGHUP, probe [fe80::1%<lanIf>]:53, and commit.
	probed = nil
	a.reconcileDNSOnce()
	if sf.sighupHits != 1 {
		t.Fatalf("expected SIGHUP after unrelated apply preserved pending rebind, got %d", sf.sighupHits)
	}
	if len(probed) == 0 || probed[0] != wantAddr {
		t.Fatalf("expected direct scoped IPv6 probe %s, got %v", wantAddr, probed)
	}
	a.dnsNova.mu.Lock()
	if a.dnsNova.lastIfIndex[lanIf] != 11 || len(a.dnsNova.pendingIfRebind) != 0 {
		t.Fatalf("reconcile did not commit recovered ifindex: idx=%v pending=%v",
			a.dnsNova.lastIfIndex, a.dnsNova.pendingIfRebind)
	}
	a.dnsNova.mu.Unlock()
}
