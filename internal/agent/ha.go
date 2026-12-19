package agent

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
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
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
)

const (
	haUnit             = "gatenova-ha.service"
	haEnvelopeAAD      = "gatenova-ha-v1"
	haReplayWindowSec  = 90
	haMaxEnvelopeBytes = 2 << 20
)

// HAStatus is returned by GET /v1/ha/status for the High Availability UI
// and health checks.
type HAStatus struct {
	Enabled         bool                 `json:"enabled"`
	Role            string               `json:"role"`
	VRRPState       string               `json:"vrrp_state"` // master | backup | fault | disabled | unknown
	VirtualRouterID int                  `json:"virtual_router_id"`
	Priority        int                  `json:"priority"`
	PeerAddress     string               `json:"peer_address"`
	PeerReachable   bool                 `json:"peer_reachable"`
	PeerHostname    string               `json:"peer_hostname,omitempty"`
	PeerRole        string               `json:"peer_role,omitempty"`
	PeerState       string               `json:"peer_state,omitempty"`
	InSync          bool                 `json:"in_sync"`
	LocalHash       string               `json:"local_hash,omitempty"`
	PeerHash        string               `json:"peer_hash,omitempty"`
	LastSync        time.Time            `json:"last_sync,omitzero"`
	LastHeartbeat   time.Time            `json:"last_heartbeat,omitzero"`
	LastError       string               `json:"last_error,omitempty"`
	VirtualIPs      []config.HAVirtualIP `json:"virtual_ips"`
}

type haEnvelope struct {
	Timestamp  int64          `json:"timestamp"`
	NodeName   string         `json:"node_name"`
	Role       string         `json:"role"`
	VRRPState  string         `json:"vrrp_state"`
	ConfigHash string         `json:"config_hash"`
	Config     *config.Config `json:"config,omitempty"`
}

type haState struct {
	mu            sync.Mutex
	vrrpState     string
	peerReachable bool
	peerHostname  string
	peerRole      string
	peerState     string
	peerHash      string
	lastSync      time.Time
	lastHeartbeat time.Time
	lastError     string

	listenAddr string
	srv        *http.Server
}

func newHAState() *haState {
	return &haState{vrrpState: "disabled"}
}

func haCipherKey(secret string) []byte {
	sum := sha256.Sum256([]byte("gatenova-ha-sync-v1:" + secret))
	return sum[:]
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

	merged.Normalize()
	return merged
}

// SetHAState records a VRRP state transition reported by keepalived's hook.
func (a *Agent) SetHAState(state string) {
	s := strings.ToLower(strings.TrimSpace(state))
	switch s {
	case "master", "backup", "fault":
	default:
		return
	}
	a.ha.mu.Lock()
	prev := a.ha.vrrpState
	a.ha.vrrpState = s
	a.ha.mu.Unlock()
	if prev != s {
		switch s {
		case "master":
			a.events.Add(LevelSuccess, "High Availability transitioned to MASTER — virtual IPs active on this node")
		case "backup":
			a.events.Add(LevelInfo, "High Availability transitioned to BACKUP — standing by")
		case "fault":
			a.events.Add(LevelError, "High Availability entered FAULT state")
		}
	}
}

func (a *Agent) applyHA(cfg *config.Config) {
	if !cfg.HA.Enabled {
		a.stopHASyncServer()
		a.ha.mu.Lock()
		a.ha.vrrpState = "disabled"
		a.ha.peerReachable = false
		a.ha.peerHostname = ""
		a.ha.peerRole = ""
		a.ha.peerState = ""
		a.ha.peerHash = ""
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
		ConfigHash: haSyncHash(cfg),
	}
	if includeCfg {
		env.Config = cfg.Clone()
	}
	return env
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
	env, err := decryptHAEnvelope(cfg.HA.SharedSecret, body, time.Now())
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
	env, err := decryptHAEnvelope(cfg.HA.SharedSecret, body, time.Now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if env.Config == nil {
		http.Error(w, "missing config payload", http.StatusBadRequest)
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
	merged := mergeHASyncConfig(a.running, env.Config)
	if err := merged.Validate(); err != nil {
		return fmt.Errorf("synced configuration invalid: %w", err)
	}
	changes := config.Diff(a.running, merged)
	if len(changes) > 0 {
		if _, err := a.applyLocked(merged, false); err != nil {
			_ = a.restoreLocked(a.running)
			return fmt.Errorf("apply failed: %w", err)
		}
		if err := a.store.saveConfig(RunningPath, merged); err != nil {
			_ = a.restoreLocked(a.running)
			return fmt.Errorf("save failed: %w", err)
		}
		a.running = merged
		a.candidate = merged.Clone()
		_ = a.store.saveConfig(CandidatePath, a.candidate)
		a.degraded = nil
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
		msg := strings.TrimSpace(string(raw))
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return reply, errors.New(msg)
	}
	return decryptHAEnvelope(cfg.HA.SharedSecret, raw, time.Now())
}

// PushHASync pushes the primary node's encrypted running config to the standby
// peer immediately.
func (a *Agent) PushHASync() (*HAStatus, error) {
	a.mu.Lock()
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
		a.ha.lastError = ""
		a.ha.mu.Unlock()
		a.events.Add(LevelInfo, "Synchronized configuration to standby node %s", cfg.HA.PeerAddress)
		return a.HAStatus(), nil
	}
	reply, err := a.sendHAEnvelope(cfg, "/ha/v1/sync", true)
	if err != nil {
		a.ha.mu.Lock()
		a.ha.peerReachable = false
		a.ha.lastError = err.Error()
		a.ha.mu.Unlock()
		a.events.Add(LevelWarn, "HA configuration sync to %s failed: %v", cfg.HA.PeerAddress, err)
		return a.HAStatus(), err
	}
	now := time.Now()
	a.ha.mu.Lock()
	a.ha.peerReachable = true
	a.ha.peerHostname = reply.NodeName
	a.ha.peerRole = reply.Role
	a.ha.peerState = reply.VRRPState
	a.ha.peerHash = reply.ConfigHash
	a.ha.lastHeartbeat = now
	a.ha.lastSync = now
	a.ha.lastError = ""
	a.ha.mu.Unlock()
	a.events.Add(LevelSuccess, "HA configuration synchronized to %s", reply.NodeName)
	return a.HAStatus(), nil
}

// TriggerHAFailover initiates a controlled failover by restarting the local
// VRRP daemon so the peer assumes MASTER ownership of all virtual IPs.
func (a *Agent) TriggerHAFailover(who string) (*HAStatus, error) {
	a.mu.Lock()
	cfg := a.running.Clone()
	a.mu.Unlock()
	if !cfg.HA.Enabled {
		return a.HAStatus(), errors.New("High Availability is disabled")
	}
	if a.sys.DryRun() {
		a.ha.mu.Lock()
		if a.ha.vrrpState == "master" {
			a.ha.vrrpState = "backup"
			a.ha.peerState = "master"
		} else {
			a.ha.vrrpState = "master"
			a.ha.peerState = "backup"
		}
		st := a.ha.vrrpState
		a.ha.mu.Unlock()
		a.events.Add(LevelWarn, "Manual HA failover triggered%s (local state is now %s)", by(who), strings.ToUpper(st))
		return a.HAStatus(), nil
	}
	if _, err := a.sys.Run("systemctl", "restart", haUnit); err != nil {
		return a.HAStatus(), fmt.Errorf("failed to restart HA daemon: %w", err)
	}
	a.events.Add(LevelWarn, "Manual HA failover triggered%s", by(who))
	return a.HAStatus(), nil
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
		a.ha.lastHeartbeat = time.Now()
		a.ha.lastError = ""
		a.ha.mu.Unlock()

		if cfg.HA.Role == config.HARolePrimary && !pending && reply.ConfigHash != haSyncHash(cfg) {
			_, _ = a.PushHASync()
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
		VirtualRouterID: cfg.HA.VirtualRouterID,
		Priority:        cfg.HA.Priority,
		PeerAddress:     cfg.HA.PeerAddress,
		PeerReachable:   a.ha.peerReachable,
		PeerHostname:    a.ha.peerHostname,
		PeerRole:        a.ha.peerRole,
		PeerState:       a.ha.peerState,
		LocalHash:       localHash,
		PeerHash:        a.ha.peerHash,
		InSync:          a.ha.peerReachable && a.ha.peerHash != "" && a.ha.peerHash == localHash,
		LastSync:        a.ha.lastSync,
		LastHeartbeat:   a.ha.lastHeartbeat,
		LastError:       a.ha.lastError,
		VirtualIPs:      append([]config.HAVirtualIP{}, cfg.HA.VirtualIPs...),
	}
	a.ha.mu.Unlock()
	return st
}
