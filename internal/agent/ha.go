package agent

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

const (
	haUnit             = "gatenova-ha.service"
	haEnvelopeAAD      = "gatenova-ha-v2"
	haFeatureDNSV2     = "dns-v2"
	haReplayWindowSec  = 90
	haMaxEnvelopeBytes = 2 << 20
	// haKDFIterations makes each guess at a shared secret cost as much as
	// a sign-in password check: the sync traffic carries the whole
	// configuration, private keys included.
	haKDFIterations = 600_000
	haVersionPause  = "Configuration sync is paused because the nodes are running incompatible versions. Upgrade both nodes to resume sync."
)

var errHAVersionPause = errors.New(haVersionPause)

// HAStatus is returned by GET /v1/ha/status for the High Availability UI
// and health checks.
type HAStatus struct {
	Enabled         bool                 `json:"enabled"`
	Role            string               `json:"role"`
	VRRPState       string               `json:"vrrp_state"` // master | backup | fault | maintenance | disabled
	Maintenance     bool                 `json:"maintenance"`
	VirtualRouterID int                  `json:"virtual_router_id"`
	Priority        int                  `json:"priority"`
	PeerAddress     string               `json:"peer_address"`
	PeerReachable   bool                 `json:"peer_reachable"`
	PeerHostname    string               `json:"peer_hostname,omitempty"`
	PeerRole        string               `json:"peer_role,omitempty"`
	PeerState       string               `json:"peer_state,omitempty"`
	PeerVersion     string               `json:"peer_version,omitempty"`
	InSync          bool                 `json:"in_sync"`
	SyncPaused      bool                 `json:"sync_paused,omitempty"`
	LocalHash       string               `json:"local_hash,omitempty"`
	PeerHash        string               `json:"peer_hash,omitempty"`
	LastSync        time.Time            `json:"last_sync,omitzero"`
	LastHeartbeat   time.Time            `json:"last_heartbeat,omitzero"`
	LastError       string               `json:"last_error,omitempty"`
	VirtualIPs      []config.HAVirtualIP `json:"virtual_ips"`
}

type haEnvelope struct {
	Names      map[string]string `json:"network_names,omitempty"`
	Addresses  map[string]string `json:"addresses,omitempty"`
	Timestamp  int64             `json:"timestamp"`
	NodeName   string            `json:"node_name"`
	Role       string            `json:"role"`
	VRRPState  string            `json:"vrrp_state"`
	Version    string            `json:"version,omitempty"`
	Features   []string          `json:"features,omitempty"`
	ConfigHash string            `json:"config_hash"`
	Config     *config.Config    `json:"config,omitempty"`
	// Sequence orders the configurations a primary sends: the later one has
	// the larger number. 2.0.0 sends none and ignores it.
	Sequence int64 `json:"sequence,omitempty"`
}

type haState struct {
	mu              sync.Mutex
	vrrpState       string
	peerReachable   bool
	peerHostname    string
	peerRole        string
	peerState       string
	peerVersion     string
	peerHash        string
	versionMismatch bool
	lastSync        time.Time
	lastHeartbeat   time.Time
	lastError       string
	addressError    string
	syncError       string

	// maintenance: VRRP is stopped on this node on purpose, so the peer
	// holds the virtual IPs until the administrator resumes it.
	maintenance bool
	// seen holds the nonces of envelopes accepted within the replay
	// window, so a captured envelope cannot be played back.
	seen map[string]time.Time
	// sequence is the last number given to a configuration (primary), or the
	// largest one received (standby).
	sequence int64

	// pushing has room for the one push that is on its way to the peer.
	pushing chan struct{}
	// pushQueued: a push waits for its turn, and will send what is current
	// by then.
	pushQueued atomic.Bool

	listenAddr string
	srv        *http.Server
}

func newHAState() *haState {
	return &haState{vrrpState: "disabled", seen: map[string]time.Time{}, pushing: make(chan struct{}, 1)}
}

var haKeys sync.Map // shared secret -> derived key

// haCipherKey derives the AES-256 key from the shared secret with
// PBKDF2-SHA256, once per secret.
func haCipherKey(secret string) []byte {
	if k, ok := haKeys.Load(secret); ok {
		return k.([]byte)
	}
	k, err := pbkdf2.Key(sha256.New, secret, []byte("gatenova-ha-sync-v2"), haKDFIterations, 32)
	if err != nil {
		// Only possible for invalid parameters, which are constants.
		panic(err)
	}
	haKeys.Store(secret, k)
	return k
}

// fresh records an envelope's nonce and reports whether it was new.
// Nonces older than twice the replay window are forgotten: the timestamp
// check rejects those envelopes anyway.
func (h *haState) fresh(nonce []byte, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.seen == nil {
		h.seen = map[string]time.Time{}
	}
	for k, t := range h.seen {
		if now.Sub(t) > 2*haReplayWindowSec*time.Second {
			delete(h.seen, k)
		}
	}
	key := string(nonce)
	if _, dup := h.seen[key]; dup {
		return false
	}
	h.seen[key] = now
	return true
}

// openHAEnvelope decrypts an envelope from the peer and refuses one that
// was already accepted.
func (a *Agent) openHAEnvelope(secret string, data []byte) (haEnvelope, error) {
	now := time.Now()
	env, err := decryptHAEnvelope(secret, data, now)
	if err != nil {
		return env, err
	}
	if !a.ha.fresh(data[:12], now) {
		return env, errors.New("replayed sync message rejected")
	}
	return env, nil
}

func encryptHAEnvelope(secret string, env haEnvelope) ([]byte, error) {
	plain, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(haCipherKey(secret))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nonce, nonce, plain, []byte(haEnvelopeAAD))
	return ct, nil
}

func decryptHAEnvelope(secret string, data []byte, now time.Time) (haEnvelope, error) {
	var env haEnvelope
	blk, err := aes.NewCipher(haCipherKey(secret))
	if err != nil {
		return env, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return env, err
	}
	ns := gcm.NonceSize()
	if len(data) <= ns {
		return env, errors.New("payload too short")
	}
	plain, err := gcm.Open(nil, data[:ns], data[ns:], []byte(haEnvelopeAAD))
	if err != nil {
		return env, errors.New("authentication failed: check cluster shared secret")
	}
	if err := json.Unmarshal(plain, &env); err != nil {
		return env, fmt.Errorf("invalid sync envelope: %w", err)
	}
	delta := now.Unix() - env.Timestamp
	if delta < -haReplayWindowSec || delta > haReplayWindowSec {
		return env, errors.New("timestamp out of sync window (check NTP clocks)")
	}
	return env, nil
}

// haSyncHash computes a stable digest of all shared configuration fields
// (excluding node-local identity such as hostname, HA role/priority/peer IP,
// and node-local interface host IPs within matching subnets).
func haSyncHash(c *config.Config) string {
	if c == nil {
		return ""
	}
	n := c.Clone()
	n.System.Hostname = ""
	n.HA.Role = ""
	n.HA.Priority = 0
	n.HA.PeerAddress = ""
	for i := range n.LANs {
		if p, err := netip.ParsePrefix(n.LANs[i].Address); err == nil {
			n.LANs[i].Address = p.Masked().String()
		}
		n.LANs[i].Devices = nil
	}
	n.IPTV.Port = "" // a port of this node
	for i := range n.WANs {
		n.WANs[i].Device = ""
		if n.WANs[i].Static != nil {
			if p, err := netip.ParsePrefix(n.WANs[i].Static.Address); err == nil {
				n.WANs[i].Static.Address = p.Masked().String()
			}
		}
	}
	b, _ := json.Marshal(n)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// Only the node itself can assign its unicast addresses. A matching
// policy hash says nothing about these host bits.
func haAddresses(c *config.Config) map[string]string {
	addresses := make(map[string]string)
	for _, l := range c.LANs {
		addresses["LAN "+l.ID] = l.Address
	}
	for _, w := range c.WANs {
		if w.Type == config.WANStatic && w.Static != nil {
			addresses["WAN "+w.ID] = w.Static.Address
		}
	}
	return addresses
}

func haNetworkNames(c *config.Config) map[string]string {
	names := make(map[string]string)
	for _, l := range c.LANs {
		names["LAN "+l.ID] = "LAN " + l.Name + " (" + l.ID + ")"
	}
	for _, w := range c.WANs {
		if w.Type == config.WANStatic {
			names["WAN "+w.ID] = "WAN " + w.Name + " (" + w.ID + ")"
		}
	}
	return names
}

func checkHAAddresses(local, primary, names map[string]string) error {
	var missing []string
	for name, address := range primary {
		p, pe := netip.ParsePrefix(address)
		l, le := netip.ParsePrefix(local[name])
		if pe != nil || le != nil || p.Masked() != l.Masked() || p.Addr() == l.Addr() {
			if label := names[name]; label != "" {
				name = label
			}
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("Configure distinct standby addresses in the primary subnets for %s", strings.Join(missing, ", "))
	}
	return nil
}

// checkPeerVersion detects a mixed-version cluster (either primary or standby
// on 2.0+ while the peer is still on 1.4.1 without dns-v2 capability) and
// pauses configuration sync instead of silently dropping settings or claiming sync.
// Called with h.mu held.
func (h *haState) checkPeerVersion(cfg *config.Config, peer haEnvelope) {
	h.peerVersion = peer.Version
	peerSupportsV2 := slices.Contains(peer.Features, haFeatureDNSV2)
	if !peerSupportsV2 {
		h.versionMismatch = true
		return
	}
	h.versionMismatch = false
	if h.syncError == haVersionPause {
		h.syncError = ""
	}
}

// Called with the HA lock held. Keep refusals visible across heartbeats.
func (h *haState) checkPeerAddresses(cfg *config.Config, peer haEnvelope) {
	if peer.Addresses == nil {
		return
	}
	local, primary := haAddresses(cfg), peer.Addresses
	names := peer.Names
	if cfg.HA.Role == config.HARolePrimary {
		local, primary = primary, local
		names = haNetworkNames(cfg)
	}
	h.addressError = ""
	if err := checkHAAddresses(local, primary, names); err != nil {
		h.addressError = err.Error()
	} else if !h.versionMismatch && h.syncError != "" && h.syncError != haVersionPause && peer.ConfigHash == haSyncHash(cfg) {
		// Host-only corrections do not change the shared policy hash,
		// so a matching heartbeat may be the only acknowledgement.
		h.syncError = ""
	}
}

// mergeHASyncConfig applies a Primary node's configuration onto a Standby
// node while preserving the Standby's local identity (hostname, HA role,
// priority, peer address, and local host IPs/NICs on matching interfaces).
func mergeHASyncConfig(local, remote *config.Config) *config.Config {
	merged := remote.Clone()
	merged.System.Hostname = local.System.Hostname
	merged.HA.Role = local.HA.Role
	merged.HA.Priority = local.HA.Priority
	merged.HA.PeerAddress = local.HA.PeerAddress

	localLANs := map[string]config.LAN{}
	for _, l := range local.LANs {
		localLANs[l.ID] = l
	}
	for i := range merged.LANs {
		if loc, ok := localLANs[merged.LANs[i].ID]; ok {
			lp, lerr := netip.ParsePrefix(loc.Address)
			rp, rerr := netip.ParsePrefix(merged.LANs[i].Address)
			if lerr == nil && rerr == nil && lp.Masked() == rp.Masked() {
				merged.LANs[i].Address = loc.Address
			}
			if len(loc.Devices) > 0 && merged.LANs[i].VLAN == 0 {
				merged.LANs[i].Devices = append([]string{}, loc.Devices...)
			}
		}
	}

	localWANs := map[string]config.WAN{}
	for _, w := range local.WANs {
		localWANs[w.ID] = w
	}
	for i := range merged.WANs {
		if loc, ok := localWANs[merged.WANs[i].ID]; ok {
			if loc.Device != "" {
				merged.WANs[i].Device = loc.Device
			}
			if loc.Static != nil && merged.WANs[i].Static != nil {
				lp, lerr := netip.ParsePrefix(loc.Static.Address)
				rp, rerr := netip.ParsePrefix(merged.WANs[i].Static.Address)
				if lerr == nil && rerr == nil && lp.Masked() == rp.Masked() {
					merged.WANs[i].Static.Address = loc.Static.Address
				}
			}
		}
	}

	// The set-top box plugs into a port of this node.
	if local.IPTV.Port != "" {
		merged.IPTV.Port = local.IPTV.Port
	}

	merged.Normalize()
	return merged
}

// SetHAState records a VRRP state transition reported by keepalived's hook
// and starts or stops the DHCP server to match: only the MASTER serves it.
func (a *Agent) SetHAState(state string) {
	s := strings.ToLower(strings.TrimSpace(state))
	switch s {
	case "master", "backup", "fault":
	default:
		return
	}
	a.ha.mu.Lock()
	if a.ha.maintenance {
		// keepalived reports on its way down; the node stays paused.
		a.ha.mu.Unlock()
		return
	}
	prev := a.ha.vrrpState
	a.ha.vrrpState = s
	a.ha.mu.Unlock()
	if prev != s {
		switch s {
		case "master":
			a.events.Add(LevelSuccess, "High Availability: this node is now MASTER and holds the virtual IPs")
		case "backup":
			a.events.Add(LevelInfo, "High Availability: this node is now BACKUP")
		case "fault":
			a.events.Add(LevelError, "High Availability: VRRP is in FAULT state on this node")
		}
		go a.syncHADHCP()
	}
}

// haDHCPActive reports whether this node serves DHCP now.
func (a *Agent) haDHCPActive(cfg *config.Config) bool {
	if !cfg.HA.Enabled {
		return true
	}
	a.ha.mu.Lock()
	st, paused := a.ha.vrrpState, a.ha.maintenance
	a.ha.mu.Unlock()
	if paused {
		return false
	}
	switch st {
	case "master":
		return true
	case "backup", "fault":
		return false
	}
	return gen.DHCPActive(cfg)
}

// syncHADHCP rewrites the DHCP settings when the node's VRRP state calls
// for DHCP to start or stop, and restarts the DHCP and DNS server.
func (a *Agent) syncHADHCP() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.running == nil || a.applied == nil || !a.running.HA.Enabled {
		return
	}
	on := a.haDHCPActive(a.running)
	files := gen.RenderDnsmasq(a.running, on)
	if sameFiles(a.applied.Components["dnsmasq"], files) {
		return
	}
	out := &gen.Output{Components: map[string][]gen.File{}, WANs: a.applied.WANs, QoS: a.applied.QoS, Sysctl: a.applied.Sysctl, DNSRevName: a.applied.DNSRevName}
	for k, v := range a.applied.Components {
		out.Components[k] = v
	}
	out.Components["dnsmasq"] = files
	if err := a.syncFiles(a.applied, out, "dnsmasq"); err != nil {
		a.events.Add(LevelError, "High Availability: the DHCP settings could not be written: %v", err)
		return
	}
	a.applied = out
	if _, err := a.sys.Run("systemctl", "restart", "gatenova-dnsmasq.service"); err != nil {
		a.events.Add(LevelError, "High Availability: the DHCP server could not be restarted: %v", err)
		return
	}
	if on {
		a.events.Add(LevelInfo, "High Availability: DHCP server started on this node")
	} else {
		a.events.Add(LevelInfo, "High Availability: DHCP server stopped; the MASTER node serves DHCP")
	}
}

func (a *Agent) applyHA(cfg *config.Config) {
	if !cfg.HA.Enabled {
		a.stopHASyncServer()
		a.ha.mu.Lock()
		a.ha.vrrpState = "disabled"
		a.ha.maintenance = false
		a.ha.peerReachable = false
		a.ha.peerHostname = ""
		a.ha.peerRole = ""
		a.ha.peerState = ""
		a.ha.peerVersion = ""
		a.ha.peerHash = ""
		a.ha.versionMismatch = false
		a.ha.addressError = ""
		a.ha.syncError = ""
		a.ha.lastError = ""
		a.ha.mu.Unlock()
		return
	}

	a.ha.mu.Lock()
	if a.ha.vrrpState == "disabled" || a.ha.vrrpState == "" {
		if cfg.HA.Role == config.HARoleStandby {
			a.ha.vrrpState = "backup"
		} else {
			a.ha.vrrpState = "master"
		}
	}
	a.ha.mu.Unlock()

	if a.sys.DryRun() {
		a.ha.mu.Lock()
		a.ha.peerReachable = true
		a.ha.peerHostname = cfg.System.Hostname + "-standby"
		if cfg.HA.Role == config.HARoleStandby {
			a.ha.peerHostname = cfg.System.Hostname + "-primary"
			a.ha.peerRole = config.HARolePrimary
			a.ha.peerState = "master"
		} else {
			a.ha.peerRole = config.HARoleStandby
			a.ha.peerState = "backup"
		}
		a.ha.peerHash = haSyncHash(cfg)
		a.ha.lastHeartbeat = time.Now()
		if a.ha.lastSync.IsZero() {
			a.ha.lastSync = time.Now()
		}
		a.ha.lastError = ""
		a.ha.mu.Unlock()
		return
	}

	syncLAN := cfg.FindLAN(cfg.HA.SyncInterface)
	if syncLAN == nil {
		return
	}
	pfx, err := netip.ParsePrefix(syncLAN.Address)
	if err != nil {
		return
	}
	addr := net.JoinHostPort(pfx.Addr().String(), fmt.Sprint(cfg.HA.SyncPort))
	a.ensureHASyncServer(addr)
}

func (a *Agent) stopHASyncServer() {
	a.ha.mu.Lock()
	srv := a.ha.srv
	a.ha.srv = nil
	a.ha.listenAddr = ""
	a.ha.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}

func (a *Agent) ensureHASyncServer(addr string) {
	a.ha.mu.Lock()
	if a.ha.listenAddr == addr && a.ha.srv != nil {
		a.ha.mu.Unlock()
		return
	}
	oldSrv := a.ha.srv
	a.ha.srv = nil
	a.ha.listenAddr = ""
	a.ha.mu.Unlock()

	if oldSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = oldSrv.Shutdown(ctx)
		cancel()
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		slog.Warn("ha sync listener", "addr", addr, "err", err)
		a.ha.mu.Lock()
		a.ha.lastError = "sync listener error: " + err.Error()
		a.ha.mu.Unlock()
		return
	}
	srv := &http.Server{
		Handler:           a.haSyncHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	a.ha.mu.Lock()
	a.ha.srv = srv
	a.ha.listenAddr = addr
	a.ha.mu.Unlock()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Warn("ha sync server stopped", "addr", addr, "err", err)
		}
	}()
}

func (a *Agent) haSyncHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /ha/v1/heartbeat", a.handleHAHeartbeat)
	mux.HandleFunc("POST /ha/v1/sync", a.handleHASyncPush)
	// A legacy standby must reject a new push before attempting its unsafe merge.
	mux.HandleFunc("POST /ha/v1/sync-local", a.handleHASyncPush)
	// v2.0.0 sync endpoint: a v1.4.1 standby returns 404 rather than silently
	// dropping v2 DNS fields or reporting a false InSync state.
	mux.HandleFunc("POST /ha/v1/sync-v2", a.handleHASyncPush)
	return mux
}

func (a *Agent) localHAEnvelope(cfg *config.Config, includeCfg bool) haEnvelope {
	a.ha.mu.Lock()
	st := a.ha.vrrpState
	a.ha.mu.Unlock()
	env := haEnvelope{
		Timestamp:  time.Now().Unix(),
		NodeName:   cfg.System.Hostname,
		Role:       cfg.HA.Role,
		VRRPState:  st,
		Version:    a.Version,
		Features:   []string{haFeatureDNSV2},
		ConfigHash: haSyncHash(cfg),
		Addresses:  haAddresses(cfg),
		Names:      haNetworkNames(cfg),
	}
	if includeCfg {
		env.Config = cfg.Clone()
		env.Sequence = a.ha.nextSequence()
	}
	return env
}

// nextSequence goes by the clock, so that numbers go on after a restart, and
// always up. When the clock was set back in between, the standby refuses what
// the primary sends until it has caught up. That cannot take longer than twice
// haReplayWindowSec: the standby takes no envelope with a time further off and
// remembers no number further ahead. Heartbeats bring the next try.
func (h *haState) nextSequence() int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sequence = max(h.sequence+1, time.Now().UnixNano())
	return h.sequence
}

func (a *Agent) handleHAHeartbeat(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	cfg := a.running.Clone()
	a.mu.Unlock()
	if !cfg.HA.Enabled {
		http.Error(w, "HA disabled", http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, haMaxEnvelopeBytes))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	env, err := a.openHAEnvelope(cfg.HA.SharedSecret, body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	a.ha.mu.Lock()
	a.ha.peerReachable = true
	a.ha.peerHostname = env.NodeName
	a.ha.peerRole = env.Role
	a.ha.peerState = env.VRRPState
	a.ha.peerHash = env.ConfigHash
	a.ha.checkPeerVersion(cfg, env)
	a.ha.checkPeerAddresses(cfg, env)
	a.ha.lastHeartbeat = time.Now()
	a.ha.lastError = ""
	a.ha.mu.Unlock()

	reply, err := encryptHAEnvelope(cfg.HA.SharedSecret, a.localHAEnvelope(cfg, false))
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(reply)
}

func (a *Agent) handleHASyncPush(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	cfg := a.running.Clone()
	a.mu.Unlock()
	if !cfg.HA.Enabled {
		http.Error(w, "HA disabled", http.StatusServiceUnavailable)
		return
	}
	if cfg.HA.Role != config.HARoleStandby {
		http.Error(w, "this node is not configured as standby", http.StatusConflict)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, haMaxEnvelopeBytes))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	env, err := a.openHAEnvelope(cfg.HA.SharedSecret, body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if env.Config == nil || env.Role != config.HARolePrimary || env.Config.HA.Role != config.HARolePrimary {
		http.Error(w, "expected a primary configuration", http.StatusBadRequest)
		return
	}
	if !slices.Contains(env.Features, haFeatureDNSV2) {
		a.ha.mu.Lock()
		changed := !a.ha.versionMismatch || a.ha.syncError != haVersionPause
		a.ha.versionMismatch = true
		a.ha.syncError = haVersionPause
		a.ha.mu.Unlock()
		if changed {
			a.events.Add(LevelWarn, "HA configuration sync paused: peer %s is running an incompatible GateNova version", cfg.HA.PeerAddress)
		}
		http.Error(w, haVersionPause, http.StatusConflict)
		return
	}
	if err := a.applyHASyncedConfig(env); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	a.mu.Lock()
	cur := a.running.Clone()
	a.mu.Unlock()
	reply, err := encryptHAEnvelope(cur.HA.SharedSecret, a.localHAEnvelope(cur, false))
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(reply)
}

func (a *Agent) applyHASyncedConfig(env haEnvelope) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending != nil {
		return errors.New("standby has a local change awaiting confirmation")
	}
	if !a.running.HA.Enabled || a.running.HA.Role != config.HARoleStandby {
		return errors.New("node is not in HA standby role")
	}
	// One that was held up on the way must not replace a newer one.
	if env.Sequence != 0 {
		a.ha.mu.Lock()
		late := env.Sequence < a.ha.sequence
		// A number far ahead, from a clock that was, must not shut out what
		// comes after the clock is right again.
		limit := time.Now().Add(haReplayWindowSec * time.Second).UnixNano()
		a.ha.sequence = max(a.ha.sequence, min(env.Sequence, limit))
		a.ha.mu.Unlock()
		if late {
			return errors.New("the standby already has a newer configuration")
		}
	}
	if env.Config.HA.Role == config.HARolePrimary {
		if err := checkHAAddresses(haAddresses(a.running), haAddresses(env.Config), haNetworkNames(env.Config)); err != nil {
			a.ha.mu.Lock()
			a.ha.addressError = err.Error()
			a.ha.mu.Unlock()
			return err
		}
	}
	merged := mergeHASyncConfig(a.running, env.Config)
	if err := merged.Validate(); err != nil {
		return fmt.Errorf("synced configuration invalid: %w", err)
	}
	changes := config.Diff(a.running, merged)
	if len(changes) > 0 {
		if _, err := a.applyLocked(merged, false); err != nil {
			err = fmt.Errorf("apply failed: %w", err)
			if failed := a.rollBackLocked(a.running, err); failed != nil {
				return failed
			}
			return err
		}
		if err := a.store.saveConfig(RunningPath, merged); err != nil {
			err = fmt.Errorf("save failed: %w", err)
			if failed := a.rollBackLocked(a.running, err); failed != nil {
				return failed
			}
			return err
		}
		a.running = merged
		a.candidate = merged.Clone()
		_ = a.store.saveConfig(CandidatePath, a.candidate)
		a.degraded = nil
		a.configWarn = ""
		a.recordLocked(changes, "ha-sync", env.NodeName)
		a.events.Add(LevelInfo, "Synchronized %d change(s) from primary node %s", len(changes), env.NodeName)
	}
	now := time.Now()
	a.ha.mu.Lock()
	a.ha.peerReachable = true
	a.ha.peerHostname = env.NodeName
	a.ha.peerRole = env.Role
	a.ha.peerState = env.VRRPState
	a.ha.peerHash = env.ConfigHash
	a.ha.lastHeartbeat = now
	a.ha.lastSync = now
	a.ha.syncError = ""
	a.ha.addressError = ""
	a.ha.lastError = ""
	a.ha.mu.Unlock()
	return nil
}

func (a *Agent) sendHAEnvelope(cfg *config.Config, endpoint string, includeCfg bool) (haEnvelope, error) {
	var reply haEnvelope
	payload, err := encryptHAEnvelope(cfg.HA.SharedSecret, a.localHAEnvelope(cfg, includeCfg))
	if err != nil {
		return reply, err
	}
	url := fmt.Sprintf("http://%s%s", net.JoinHostPort(cfg.HA.PeerAddress, fmt.Sprint(cfg.HA.SyncPort)), endpoint)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return reply, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(req)
	if err != nil {
		return reply, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, haMaxEnvelopeBytes))
	if err != nil {
		return reply, err
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound && includeCfg {
			if endpoint == "/ha/v1/sync-v2" {
				return reply, errHAVersionPause
			}
			return reply, errors.New("standby does not support address checks; upgrade it before syncing")
		}
		msg := strings.TrimSpace(string(raw))
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return reply, errors.New(msg)
	}
	return a.openHAEnvelope(cfg.HA.SharedSecret, raw)
}

// A push skipped during confirmation may still be due after a rollback.
// The heartbeat loop retries if the peer is offline.
func (a *Agent) syncCommittedLocked() {
	if a.running.HA.Enabled && a.running.HA.Role == config.HARolePrimary {
		if a.ha.pushQueued.CompareAndSwap(false, true) {
			go func() { _, _ = a.PushHASync() }()
		}
	}
}

// PushHASync pushes the primary node's encrypted running config to the standby
// peer. One goes out at a time, so that they arrive in order; each takes what
// is current when its turn comes.
func (a *Agent) PushHASync() (*HAStatus, error) {
	a.ha.pushing <- struct{}{}
	defer func() { <-a.ha.pushing }()
	a.ha.pushQueued.Store(false)
	a.mu.Lock()
	// The heartbeat may predate a pending change. Check and copy the
	// configuration under the same lock for every caller.
	if a.pending != nil {
		a.mu.Unlock()
		return a.HAStatus(), ErrConfirmPending
	}
	cfg := a.running.Clone()
	a.mu.Unlock()
	if !cfg.HA.Enabled {
		return a.HAStatus(), errors.New("High Availability is disabled")
	}
	if cfg.HA.Role != config.HARolePrimary {
		return a.HAStatus(), errors.New("configuration sync must be initiated from the primary node")
	}
	if a.sys.DryRun() {
		now := time.Now()
		a.ha.mu.Lock()
		a.ha.peerReachable = true
		a.ha.peerHash = haSyncHash(cfg)
		a.ha.lastHeartbeat = now
		a.ha.lastSync = now
		a.ha.syncError = ""
		a.ha.lastError = ""
		a.ha.mu.Unlock()
		a.events.Add(LevelInfo, "Synchronized configuration to standby node %s", cfg.HA.PeerAddress)
		return a.HAStatus(), nil
	}
	a.ha.mu.Lock()
	mismatch := a.ha.versionMismatch
	a.ha.mu.Unlock()
	if mismatch {
		a.ha.mu.Lock()
		changed := a.ha.syncError != haVersionPause
		a.ha.syncError = haVersionPause
		a.ha.mu.Unlock()
		if changed {
			a.events.Add(LevelWarn, "HA configuration sync paused: peer %s is running an incompatible GateNova version", cfg.HA.PeerAddress)
		}
		return a.HAStatus(), errors.New(haVersionPause)
	}
	reply, err := a.sendHAEnvelope(cfg, "/ha/v1/sync-v2", true)
	if err != nil {
		a.ha.mu.Lock()
		if errors.Is(err, errHAVersionPause) {
			a.ha.versionMismatch = true
		}
		// Heartbeats determine reachability. A rejected configuration
		// can persist over many healthy heartbeat intervals.
		changed := a.ha.syncError != err.Error()
		a.ha.syncError = err.Error()
		a.ha.mu.Unlock()
		if changed {
			a.events.Add(LevelWarn, "HA configuration sync to %s failed: %v", cfg.HA.PeerAddress, err)
		}
		return a.HAStatus(), err
	}
	now := time.Now()
	a.ha.mu.Lock()
	a.ha.peerReachable = true
	a.ha.peerHostname = reply.NodeName
	a.ha.peerRole = reply.Role
	a.ha.peerState = reply.VRRPState
	a.ha.peerHash = reply.ConfigHash
	a.ha.checkPeerVersion(cfg, reply)
	a.ha.checkPeerAddresses(cfg, reply)
	a.ha.lastHeartbeat = now
	a.ha.lastSync = now
	a.ha.syncError = ""
	a.ha.lastError = ""
	a.ha.mu.Unlock()
	a.events.Add(LevelSuccess, "HA configuration synchronized to %s", reply.NodeName)
	return a.HAStatus(), nil
}

// FailoverHA hands the virtual IPs to the peer by pausing VRRP on this
// node: keepalived stops, the peer becomes MASTER within a second or two,
// and this node stays out of the election (whatever the preempt setting)
// until ResumeHA. Restarting keepalived instead would let a node with
// preempt take the virtual IPs straight back.
func (a *Agent) FailoverHA(who string) (*HAStatus, error) {
	a.mu.Lock()
	cfg := a.running.Clone()
	a.mu.Unlock()
	if !cfg.HA.Enabled {
		return a.HAStatus(), errors.New("High Availability is off")
	}
	a.ha.mu.Lock()
	st, paused := a.ha.vrrpState, a.ha.maintenance
	a.ha.mu.Unlock()
	if paused {
		return a.HAStatus(), errors.New("this node is already paused")
	}
	if st != "master" {
		return a.HAStatus(), errors.New("this node is not MASTER, so there is nothing to hand over")
	}
	if !a.ha.peerReachableNow() && !a.sys.DryRun() {
		return a.HAStatus(), errors.New("the peer node is not reachable, so it could not take over")
	}
	if !a.sys.DryRun() {
		if _, err := a.sys.Run("systemctl", "stop", haUnit); err != nil {
			return a.HAStatus(), fmt.Errorf("VRRP could not be stopped: %w", err)
		}
	}
	a.ha.mu.Lock()
	a.ha.maintenance = true
	a.ha.vrrpState = "maintenance"
	if a.sys.DryRun() {
		a.ha.peerState = "master"
	}
	a.ha.mu.Unlock()
	a.events.Add(LevelWarn, "High Availability: virtual IPs handed to the peer node%s; this node is paused", by(who))
	go a.syncHADHCP()
	return a.HAStatus(), nil
}

// ResumeHA lets a paused node take part in VRRP again. It comes back as
// BACKUP, or takes the virtual IPs back if it has preempt and the higher
// priority.
func (a *Agent) ResumeHA(who string) (*HAStatus, error) {
	a.mu.Lock()
	cfg := a.running.Clone()
	a.mu.Unlock()
	if !cfg.HA.Enabled {
		return a.HAStatus(), errors.New("High Availability is off")
	}
	a.ha.mu.Lock()
	paused := a.ha.maintenance
	a.ha.mu.Unlock()
	if !paused {
		return a.HAStatus(), errors.New("this node is not paused")
	}
	if !a.sys.DryRun() {
		if _, err := a.sys.Run("systemctl", "start", haUnit); err != nil {
			return a.HAStatus(), fmt.Errorf("VRRP could not be started: %w", err)
		}
	}
	a.ha.mu.Lock()
	a.ha.maintenance = false
	a.ha.vrrpState = "backup"
	if a.sys.DryRun() && cfg.HA.Preempt && cfg.HA.Role == config.HARolePrimary {
		a.ha.vrrpState = "master"
		a.ha.peerState = "backup"
	}
	a.ha.mu.Unlock()
	a.events.Add(LevelInfo, "High Availability: VRRP resumed on this node%s", by(who))
	go a.syncHADHCP()
	return a.HAStatus(), nil
}

// paused reports whether VRRP is stopped on purpose on this node.
func (h *haState) paused() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.maintenance
}

func (h *haState) peerReachableNow() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.peerReachable
}

func (a *Agent) haLoop() {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for range t.C {
		a.mu.Lock()
		if a.running == nil || !a.running.HA.Enabled {
			a.mu.Unlock()
			continue
		}
		cfg := a.running.Clone()
		pending := a.pending != nil
		a.mu.Unlock()

		if a.sys.DryRun() {
			a.ha.mu.Lock()
			a.ha.lastHeartbeat = time.Now()
			a.ha.mu.Unlock()
			continue
		}

		reply, err := a.sendHAEnvelope(cfg, "/ha/v1/heartbeat", false)
		if err != nil {
			a.ha.mu.Lock()
			a.ha.peerReachable = false
			a.ha.lastError = err.Error()
			a.ha.mu.Unlock()
			continue
		}
		a.ha.mu.Lock()
		a.ha.peerReachable = true
		a.ha.peerHostname = reply.NodeName
		a.ha.peerRole = reply.Role
		a.ha.peerState = reply.VRRPState
		a.ha.peerHash = reply.ConfigHash
		a.ha.checkPeerVersion(cfg, reply)
		a.ha.checkPeerAddresses(cfg, reply)
		mismatch := a.ha.versionMismatch
		a.ha.lastHeartbeat = time.Now()
		a.ha.lastError = ""
		a.ha.mu.Unlock()

		if cfg.HA.Role == config.HARolePrimary && !pending && !mismatch && reply.ConfigHash != haSyncHash(cfg) {
			// In the background: a slow push must not hold up heartbeats.
			a.mu.Lock()
			a.syncCommittedLocked()
			a.mu.Unlock()
		}
	}
}

// HAStatus returns the live cluster, VRRP, and config sync status.
func (a *Agent) HAStatus() *HAStatus {
	a.mu.Lock()
	cfg := a.running
	a.mu.Unlock()
	if cfg == nil || !cfg.HA.Enabled {
		return &HAStatus{
			Enabled:    false,
			VRRPState:  "disabled",
			VirtualIPs: []config.HAVirtualIP{},
		}
	}
	localHash := haSyncHash(cfg)
	a.ha.mu.Lock()
	st := &HAStatus{
		Enabled:         true,
		Role:            cfg.HA.Role,
		VRRPState:       a.ha.vrrpState,
		Maintenance:     a.ha.maintenance,
		VirtualRouterID: cfg.HA.VirtualRouterID,
		Priority:        cfg.HA.Priority,
		PeerAddress:     cfg.HA.PeerAddress,
		PeerReachable:   a.ha.peerReachable,
		PeerHostname:    a.ha.peerHostname,
		PeerRole:        a.ha.peerRole,
		PeerState:       a.ha.peerState,
		PeerVersion:     a.ha.peerVersion,
		LocalHash:       localHash,
		PeerHash:        a.ha.peerHash,
		InSync:          a.ha.peerReachable && a.ha.peerHash != "" && a.ha.peerHash == localHash && !a.ha.versionMismatch,
		SyncPaused:      a.ha.versionMismatch,
		LastSync:        a.ha.lastSync,
		LastHeartbeat:   a.ha.lastHeartbeat,
		LastError:       a.ha.lastError,
		VirtualIPs:      append([]config.HAVirtualIP{}, cfg.HA.VirtualIPs...),
	}
	if a.ha.versionMismatch {
		st.InSync = false
		st.SyncPaused = true
		if st.PeerReachable || st.LastError == "" {
			st.LastError = haVersionPause
		}
	}
	if a.ha.syncError != "" {
		st.InSync = false
		if st.PeerReachable || st.LastError == "" {
			st.LastError = a.ha.syncError
		}
	}
	if a.ha.addressError != "" {
		st.InSync = false
		st.LastError = a.ha.addressError
	}
	a.ha.mu.Unlock()
	return st
}
