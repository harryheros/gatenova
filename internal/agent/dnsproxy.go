package agent

import (
	"encoding/json"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/dnsproxy"
	"gatenova/internal/gen"
)

const dnsProxyUnit = "gatenova-dns-proxy.service"

// EncryptedInfo is the encrypted DNS part of /v1/status.
type EncryptedInfo struct {
	// State: starting, ok, fallback (answering unencrypted through the
	// ISP's servers) or down (names that are not cached do not resolve).
	State     string                  `json:"state"`
	Message   string                  `json:"message,omitempty"`
	Fallback  bool                    `json:"fallback"` // allowed by the settings
	Servers   []dnsproxy.ServerStatus `json:"servers"`
	Encrypted uint64                  `json:"encrypted"`
	Clear     uint64                  `json:"clear"`
	Failed    uint64                  `json:"failed"`
	LastClear time.Time               `json:"last_clear,omitzero"`
}

// dnsProxyState remembers when the forwarder was last (re)started and what
// the watch loop last reported.
type dnsProxyState struct {
	mu       sync.Mutex
	started  time.Time
	reported string
}

func (s *dnsProxyState) restarted(t time.Time) {
	s.mu.Lock()
	s.started = t
	s.mu.Unlock()
}

func (s *dnsProxyState) since() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.started
}

// encryptedState reads the forwarder's status file against the settings.
// started is when the agent last (re)started it.
func encryptedState(cfg *config.Config, raw []byte, readErr error, started, now time.Time) *EncryptedInfo {
	want := cfg.DNS.EncryptedServers()
	info := &EncryptedInfo{Fallback: cfg.DNS.Encrypted.Fallback}
	var st dnsproxy.Status
	fresh := readErr == nil && json.Unmarshal(raw, &st) == nil && !st.Started.Before(started.Add(-2*time.Second)) && sameServers(st.Servers, want)
	if !fresh {
		for _, s := range want {
			info.Servers = append(info.Servers, dnsproxy.ServerStatus{Proto: s.Proto, Host: s.Host, Addr: s.Addr, Port: s.Port, Path: s.Path, State: "unknown"})
		}
		if now.Sub(started) < 30*time.Second {
			info.State, info.Message = "starting", "Starting the encrypted DNS service"
		} else {
			info.State, info.Message = "down", "The encrypted DNS service is not running"
		}
		return info
	}
	info.Servers = st.Servers
	info.Encrypted, info.Clear, info.Failed, info.LastClear = st.Encrypted, st.Clear, st.Failed, st.LastClear
	if now.Sub(st.Updated) > 30*time.Second {
		info.State, info.Message = "down", "The encrypted DNS service stopped responding"
		return info
	}
	known, lastErr := false, ""
	for _, s := range st.Servers {
		if s.State == "ok" {
			info.State = "ok"
			return info
		}
		if s.State == "failing" {
			known = true
			if lastErr == "" {
				lastErr = s.LastError
			}
		}
	}
	switch {
	case !known:
		info.State, info.Message = "starting", "Checking the servers"
	case info.Fallback:
		info.State, info.Message = "fallback", "No encrypted server is answering ("+lastErr+"); using your ISP's DNS servers, unencrypted"
	default:
		info.State, info.Message = "down", "No encrypted server is answering ("+lastErr+")"
	}
	return info
}

func sameServers(got []dnsproxy.ServerStatus, want []config.EncryptedServer) bool {
	if len(got) != len(want) {
		return false
	}
	for i, w := range want {
		g := got[i]
		if g.Proto != w.Proto || g.Host != w.Host || g.Addr != w.Addr || g.Port != w.Port || g.Path != w.Path {
			return false
		}
	}
	return true
}

func (a *Agent) encryptedInfo(cfg *config.Config) *EncryptedInfo {
	if cfg.DNS.Upstream != config.DNSEncrypted {
		return nil
	}
	if a.sys.DryRun() {
		return demoEncrypted(cfg)
	}
	raw, err := a.sys.ReadFile(gen.DNSProxyStatus)
	return encryptedState(cfg, raw, err, a.dnsProxy.since(), time.Now())
}

// dnsWatchLoop records the moments encrypted DNS stops or starts working
// in the event list.
func (a *Agent) dnsWatchLoop() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for range t.C {
		a.mu.Lock()
		cfg := a.running
		a.mu.Unlock()
		a.dnsWatch(a.encryptedInfo(cfg))
	}
}

func (a *Agent) dnsWatch(info *EncryptedInfo) {
	s := a.dnsProxy
	s.mu.Lock()
	prev := s.reported
	now := ""
	if info != nil && info.State != "starting" {
		now = info.State
	}
	if now == "" || now == prev {
		if info == nil {
			s.reported = ""
		}
		s.mu.Unlock()
		return
	}
	s.reported = now
	s.mu.Unlock()
	switch now {
	case "down":
		a.events.Add(LevelError, "Encrypted DNS: %s. Names that are not cached do not resolve.", lowerFirst(info.Message))
	case "fallback":
		a.events.Add(LevelWarn, "Encrypted DNS: %s.", lowerFirst(info.Message))
	case "ok":
		if prev == "down" || prev == "fallback" {
			a.events.Add(LevelSuccess, "Encrypted DNS is answering again")
		}
	}
}

func lowerFirst(s string) string {
	if s == "" || strings.HasPrefix(s, "DNS") {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// resetDNSProxy makes the forwarder drop its upstream connections: the
// router's own traffic has moved to another WAN, and connections made on
// the old one would only time out.
func (a *Agent) resetDNSProxy() {
	a.mu.Lock()
	on := a.running != nil && (a.running.DNS.Upstream == config.DNSEncrypted || a.running.DNS.Filter.Enabled)
	a.mu.Unlock()
	if on {
		_, _ = a.sys.Run("systemctl", "kill", "--signal=SIGHUP", "--kill-whom=main", dnsProxyUnit)
	}
}

func demoEncrypted(cfg *config.Config) *EncryptedInfo {
	info := &EncryptedInfo{State: "ok", Fallback: cfg.DNS.Encrypted.Fallback, Encrypted: 18342}
	now := time.Now()
	for i, s := range cfg.DNS.EncryptedServers() {
		info.Servers = append(info.Servers, dnsproxy.ServerStatus{Proto: s.Proto, Host: s.Host, Addr: s.Addr, Port: s.Port, Path: s.Path,
			State: "ok", LatencyMs: 14.2 + 3.1*float64(i), Answers: uint64(18342 / (i*40 + 1)), LastOK: now.Add(-time.Duration(i*40+2) * time.Second)})
	}
	return info
}
