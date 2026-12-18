// Package dnsproxy is GateNova's encrypted DNS forwarder. dnsmasq keeps
// answering the LANs (DHCP names, cache, rebinding protection) and sends
// what it cannot answer to this proxy on 127.0.0.1, which passes it on
// over DNS over TLS (RFC 7858) or DNS over HTTPS (RFC 8484).
//
// It runs as its own unprivileged service. Its outgoing connections are
// ordinary router traffic, so they follow the active WAN like everything
// else the router sends; on a WAN change the agent sends SIGHUP and every
// connection is started again on the new line.
package dnsproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Server is one encrypted upstream.
type Server struct {
	Proto string `json:"proto"`          // "dot" or "doh"
	Host  string `json:"host"`           // the name its certificate must carry
	Addr  string `json:"addr,omitempty"` // address to connect to; empty: look Host up
	Port  int    `json:"port"`
	Path  string `json:"path,omitempty"` // DNS over HTTPS only, e.g. /dns-query
}

// Config is written by the agent (gen.renderDNSProxy).
type Config struct {
	Listen  string   `json:"listen"`
	Servers []Server `json:"servers,omitempty"`
	// PlainUpstreams lists plain DNS servers (host:port) used when DNS
	// filtering runs without encrypted upstream DNS.
	PlainUpstreams []string `json:"plain_upstreams,omitempty"`
	// Fallback lists plain DNS servers (host:port) asked only when no
	// encrypted server answers. Empty: a query is never sent unencrypted.
	Fallback []string `json:"fallback,omitempty"`
	// Status is the file the proxy keeps its state in for the agent.
	Status string `json:"status,omitempty"`

	// Optional domain filtering (malicious/ad blocklists + inline lists).
	BlocklistFile  string   `json:"blocklist_file,omitempty"`
	BlockedDomains []string `json:"blocked_domains,omitempty"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`

	// RootCAs replaces the system's trusted certificates (tests).
	RootCAs *x509.CertPool `json:"-"`
}

func LoadConfig(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Status is what the proxy reports to the agent.
type Status struct {
	Started time.Time      `json:"started"`
	Updated time.Time      `json:"updated"`
	Servers []ServerStatus `json:"servers"`
	// Answers to the LANs, by how they were obtained.
	Encrypted uint64 `json:"encrypted"`
	Clear     uint64 `json:"clear"`  // from a fallback server
	Failed    uint64 `json:"failed"` // SERVFAIL: nothing answered
	// FallbackAllowed: plain servers are configured as a last resort.
	FallbackAllowed bool           `json:"fallback_allowed"`
	LastClear       time.Time      `json:"last_clear,omitzero"`
	LastFailed      time.Time      `json:"last_failed,omitzero"`
	Blocked         uint64         `json:"blocked,omitempty"`
	FilterRules     int            `json:"filter_rules,omitempty"`
	TopBlocked      []BlockedCount `json:"top_blocked,omitempty"`
}

type ServerStatus struct {
	Proto       string    `json:"proto"`
	Host        string    `json:"host"`
	Addr        string    `json:"addr,omitempty"`
	Port        int       `json:"port"`
	Path        string    `json:"path,omitempty"`
	State       string    `json:"state"` // unknown, ok, failing
	LatencyMs   float64   `json:"latency_ms"`
	Answers     uint64    `json:"answers"`
	Errors      uint64    `json:"errors"`
	LastOK      time.Time `json:"last_ok,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
	LastErrorAt time.Time `json:"last_error_at,omitzero"`
}

type exchanger interface {
	exchange(ctx context.Context, q []byte) ([]byte, error)
	reset()
}

type upstream struct {
	ex exchanger

	mu      sync.Mutex
	st      ServerStatus
	fails   int       // consecutive
	retryAt time.Time // skipped by queries until then
	lastTry time.Time
	probing bool
}

type Proxy struct {
	cfg    Config
	ups    []*upstream
	filter *DomainFilter
	sem    chan struct{}

	// Per server and per query; a client resolver retries after about 5 s.
	attempt, total time.Duration

	mu     sync.Mutex
	status Status
	dirty  bool
	ln     net.Listener
	pc     net.PacketConn

	noProbes bool // tests that count connections
}

func New(cfg Config) (*Proxy, error) {
	if len(cfg.Servers) == 0 && len(cfg.PlainUpstreams) == 0 {
		return nil, errors.New("no servers")
	}
	p := &Proxy{cfg: cfg, sem: make(chan struct{}, 512), attempt: 2 * time.Second, total: 4 * time.Second}
	if cfg.BlocklistFile != "" || len(cfg.BlockedDomains) > 0 || len(cfg.AllowedDomains) > 0 {
		p.filter = NewDomainFilter(cfg.BlocklistFile, cfg.BlockedDomains, cfg.AllowedDomains)
	}
	for i, s := range cfg.Servers {
		if s.Host == "" || s.Port < 1 || s.Port > 65535 {
			return nil, fmt.Errorf("server %d: host and port are required", i+1)
		}
		tc := &tls.Config{ServerName: s.Host, MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs}
		u := &upstream{st: ServerStatus{Proto: s.Proto, Host: s.Host, Addr: s.Addr, Port: s.Port, Path: s.Path, State: "unknown"}}
		switch s.Proto {
		case "dot":
			u.ex = newDoT(s, tc)
		case "doh":
			if !strings.HasPrefix(s.Path, "/") {
				return nil, fmt.Errorf("server %d: DNS over HTTPS needs a path", i+1)
			}
			u.ex = newDoH(s, tc)
		default:
			return nil, fmt.Errorf("server %d: unknown protocol %q", i+1, s.Proto)
		}
		p.ups = append(p.ups, u)
	}
	now := time.Now()
	p.status = Status{Started: now, Updated: now, FallbackAllowed: len(cfg.Fallback) > 0}
	return p, nil
}

// Listen opens the UDP and TCP sockets on the same port.
func (p *Proxy) Listen() error {
	var err error
	for try := 0; try < 10; try++ {
		if p.pc, err = net.ListenPacket("udp", p.cfg.Listen); err != nil {
			return err
		}
		if p.ln, err = net.Listen("tcp", p.pc.LocalAddr().String()); err == nil {
			return nil
		}
		p.pc.Close()
		if _, port, _ := net.SplitHostPort(p.cfg.Listen); port != "0" {
			return err
		}
	}
	return err
}

// Addr is the listening address (useful with port 0).
func (p *Proxy) Addr() string { return p.pc.LocalAddr().String() }

// Serve answers queries until ctx ends. Listen must have been called.
func (p *Proxy) Serve(ctx context.Context) error {
	go p.serveUDP(ctx)
	go p.serveTCP(ctx)
	if !p.noProbes {
		go p.probeLoop(ctx)
	}
	if p.cfg.Status != "" {
		go p.statusLoop(ctx)
	}
	<-ctx.Done()
	p.pc.Close()
	p.ln.Close()
	if p.cfg.Status != "" {
		_ = p.writeStatus()
	}
	return nil
}

func (p *Proxy) serveUDP(ctx context.Context) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := p.pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n < headerLen || buf[2]&0x80 != 0 {
			continue
		}
		q := bytes.Clone(buf[:n])
		select {
		case p.sem <- struct{}{}:
		default:
			continue // overloaded: dnsmasq asks again
		}
		go func() {
			defer func() { <-p.sem }()
			r := p.Exchange(ctx, q)
			if len(r) > udpSize(q) {
				r = truncate(r)
			}
			_, _ = p.pc.WriteTo(r, addr)
		}()
	}
}

func (p *Proxy) serveTCP(ctx context.Context) {
	tcpSem := make(chan struct{}, 64)
	for {
		c, err := p.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case tcpSem <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { <-tcpSem }()
			p.serveConn(ctx, c)
		}()
	}
}

func (p *Proxy) serveConn(ctx context.Context, c net.Conn) {
	defer c.Close()
	var wmu sync.Mutex
	var wg sync.WaitGroup
	defer wg.Wait()
	var lb [2]byte
	for {
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(c, q); err != nil || len(q) < headerLen || q[2]&0x80 != 0 {
			return
		}
		select {
		case p.sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-p.sem }()
			r := p.Exchange(ctx, q)
			if len(r) > 65535 {
				r = reply(q, rcodeServFail, false)
			}
			out := make([]byte, 2+len(r))
			binary.BigEndian.PutUint16(out, uint16(len(r)))
			copy(out[2:], r)
			wmu.Lock()
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, _ = c.Write(out)
			wmu.Unlock()
		}()
	}
}

// Exchange answers one query: blocked domains get NXDOMAIN immediately;
// otherwise the first encrypted server (or configured plain upstream) answers,
// else a fallback server if allowed, else SERVFAIL.
func (p *Proxy) Exchange(ctx context.Context, q []byte) []byte {
	if p.filter != nil {
		if name, ok := questionName(q); ok && p.filter.Match(name) {
			p.count(func(*Status) {})
			return reply(q, rcodeNXDomain, false)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, p.total)
	defer cancel()
	for _, u := range p.ready() {
		if ctx.Err() != nil {
			break
		}
		r, err := p.try(ctx, u, q)
		if errors.As(err, new(staleError)) && ctx.Err() == nil {
			r, err = p.try(ctx, u, q)
		}
		if err == nil {
			p.count(func(s *Status) { s.Encrypted++ })
			return r
		}
	}
	plain := p.cfg.Fallback
	if len(p.ups) == 0 {
		plain = p.cfg.PlainUpstreams
	}
	for _, addr := range plain {
		if ctx.Err() != nil {
			break
		}
		timeout := 2 * time.Second
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if rem <= 0 {
				break
			}
			if rem < timeout {
				timeout = rem
			}
		}
		if r, err := plainExchange(addr, q, timeout); err == nil {
			p.count(func(s *Status) {
				s.Clear++
				if len(p.ups) > 0 {
					s.LastClear = time.Now()
				}
			})
			return r
		}
	}
	p.count(func(s *Status) { s.Failed++; s.LastFailed = time.Now() })
	return reply(q, rcodeServFail, false)
}

func (p *Proxy) try(ctx context.Context, u *upstream, q []byte) ([]byte, error) {
	actx, cancel := context.WithTimeout(ctx, p.attempt)
	defer cancel()
	start := time.Now()
	u.mu.Lock()
	u.lastTry = start
	u.mu.Unlock()
	r, err := u.ex.exchange(actx, q)
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		return nil, err // shutting down: says nothing about the server
	}
	if errors.As(err, new(staleError)) && ctx.Err() == nil {
		return nil, err // tried again right away; that try is recorded
	}
	p.record(u, err, time.Since(start))
	return r, err
}

// ready lists the servers queries may use now, in configured order. A
// server that failed twice in a row rests for a while (2 s, doubling up
// to 30 s); the probe loop checks it again when its rest is over.
func (p *Proxy) ready() []*upstream {
	now := time.Now()
	var out []*upstream
	for _, u := range p.ups {
		u.mu.Lock()
		if !now.Before(u.retryAt) {
			out = append(out, u)
		}
		u.mu.Unlock()
	}
	return out
}

func (p *Proxy) record(u *upstream, err error, took time.Duration) {
	u.mu.Lock()
	now := time.Now()
	before := u.st.State
	if err == nil {
		ms := float64(took.Microseconds()) / 1000
		if u.st.LatencyMs == 0 {
			u.st.LatencyMs = ms
		} else {
			u.st.LatencyMs = 0.7*u.st.LatencyMs + 0.3*ms
		}
		u.st.Answers++
		u.st.LastOK = now
		u.st.State = "ok"
		u.fails = 0
		u.retryAt = time.Time{}
	} else {
		u.st.Errors++
		u.st.LastError = describe(err)
		u.st.LastErrorAt = now
		u.st.State = "failing"
		u.fails++
		if u.fails >= 2 {
			rest := min(2*time.Second<<min(u.fails-2, 4), 30*time.Second)
			u.retryAt = now.Add(rest)
		}
	}
	after, host, msg := u.st.State, u.label(), u.st.LastError
	u.mu.Unlock()
	if before != after {
		if after == "ok" {
			slog.Info("encrypted DNS server answering", "server", host)
		} else {
			slog.Warn("encrypted DNS server failing", "server", host, "err", msg)
		}
	}
	p.mu.Lock()
	p.dirty = true
	p.mu.Unlock()
}

func (u *upstream) label() string {
	if u.st.Addr != "" {
		return u.st.Proto + "://" + u.st.Addr + " (" + u.st.Host + ")"
	}
	return u.st.Proto + "://" + u.st.Host
}

func (p *Proxy) count(f func(*Status)) {
	p.mu.Lock()
	f(&p.status)
	p.dirty = true
	p.mu.Unlock()
}

// describe turns an error into a short sentence for the interface.
func describe(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "no answer in time"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	var ne *net.OpError
	if errors.As(err, &ne) && ne.Err != nil {
		if ne.Timeout() {
			return "no answer in time"
		}
		s := ne.Err.Error()
		if i := strings.LastIndex(s, ": "); i >= 0 {
			s = s[i+2:]
		}
		return ne.Op + ": " + s
	}
	var ce *tls.CertificateVerificationError
	if errors.As(err, &ce) {
		return "certificate not accepted: " + strings.TrimPrefix(ce.Err.Error(), "x509: ")
	}
	return err.Error()
}

// Reset drops every upstream connection (after a WAN change), reloads any
// updated DNS blocklist, and checks every server again right away.
func (p *Proxy) Reset() {
	if p.filter != nil {
		p.filter.Reload()
	}
	for _, u := range p.ups {
		u.ex.reset()
		u.mu.Lock()
		u.lastTry = time.Time{}
		u.retryAt = time.Time{}
		u.fails = 0
		u.mu.Unlock()
	}
}

// probeLoop keeps every server's state current: idle servers are asked a
// small question each minute, resting ones as soon as their rest is over.
func (p *Proxy) probeLoop(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		now := time.Now()
		for _, u := range p.ups {
			u.mu.Lock()
			due := !u.probing && (now.Sub(u.lastTry) >= time.Minute || (!u.retryAt.IsZero() && !now.Before(u.retryAt)))
			if due {
				u.probing = true
			}
			u.mu.Unlock()
			if due {
				go func() {
					_, _ = p.try(ctx, u, probeQuery(uint16(rand.Uint32())))
					u.mu.Lock()
					u.probing = false
					u.mu.Unlock()
				}()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Status returns a snapshot.
func (p *Proxy) Status() Status {
	p.mu.Lock()
	st := p.status
	p.mu.Unlock()
	st.Updated = time.Now()
	st.Servers = make([]ServerStatus, len(p.ups))
	for i, u := range p.ups {
		u.mu.Lock()
		st.Servers[i] = u.st
		u.mu.Unlock()
	}
	if p.filter != nil {
		st.FilterRules, st.Blocked, st.TopBlocked = p.filter.Stats()
	}
	return st
}

// statusLoop rewrites the status file when something changed, and at
// least every 10 s so the agent can tell the proxy is alive.
func (p *Proxy) statusLoop(ctx context.Context) {
	_ = p.writeStatus()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		p.mu.Lock()
		dirty := p.dirty
		p.dirty = false
		p.mu.Unlock()
		if dirty || time.Since(last) >= 10*time.Second {
			if err := p.writeStatus(); err != nil {
				slog.Warn("status file", "err", err)
			}
			last = time.Now()
		}
	}
}

func (p *Proxy) writeStatus() error {
	b, _ := json.Marshal(p.Status())
	tmp, err := os.CreateTemp(filepath.Dir(p.cfg.Status), ".status-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p.cfg.Status)
}

// plainExchange asks a plain DNS server over UDP, and over TCP if the
// answer was truncated.
func plainExchange(addr string, q []byte, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	c, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(deadline)
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		r := buf[:n]
		if !validAnswer(q, r) {
			continue // not ours: keep waiting
		}
		if r[2]&0x02 == 0 {
			return bytes.Clone(r), nil
		}
		break
	}
	rem := time.Until(deadline)
	if rem <= 0 {
		return nil, context.DeadlineExceeded
	}
	tc, err := net.DialTimeout("tcp", addr, rem)
	if err != nil {
		return nil, err
	}
	defer tc.Close()
	_ = tc.SetDeadline(deadline)
	msg := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(msg, uint16(len(q)))
	copy(msg[2:], q)
	if _, err := tc.Write(msg); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(tc, lb[:]); err != nil {
		return nil, err
	}
	r := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(tc, r); err != nil {
		return nil, err
	}
	if !validAnswer(q, r) {
		return nil, errors.New("answer does not match the question")
	}
	return r, nil
}
