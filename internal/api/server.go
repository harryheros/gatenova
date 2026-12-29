// Package api is the unprivileged web side of GateNova: it serves the UI,
// handles sign-in, and relays a fixed set of requests to the agent over a
// Unix socket. It runs as its own user and cannot change the system by
// itself.
package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Options struct {
	Listen     string // e.g. ":443"
	HTTPListen string // e.g. ":80" (redirects to HTTPS); empty disables
	AutoPort   bool   // follow management.https_port from the agent when changed
	AgentSock  string
	DataDir    string // accounts, TLS cert
	Static     fs.FS
	Dev        bool // plain HTTP, non-Secure cookies (development only)
}

type Server struct {
	opt    Options
	auth   *Auth
	certs  *certStore
	acme   *acmeManager
	audit  *auditLog
	tokens *tokenStore
	agent  *http.Client
	proxy  *httputil.ReverseProxy
	// viewerProxy blanks passwords, keys and tokens in what read-only
	// accounts receive.
	viewerProxy *httputil.ReverseProxy

	namesMu sync.RWMutex
	names   map[string]bool // host names the UI may be reached by
	httpsMu sync.RWMutex
	httpsPt int
	portCh  chan int
}

func New(opt Options) *Server {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", opt.AgentSock)
		},
		MaxIdleConns: 16,
	}
	target, _ := url.Parse("http://agent")
	px := httputil.NewSingleHostReverseProxy(target)
	px.Transport = tr
	px.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		slog.Warn("agent unreachable", "err", err)
		writeJSON(w, 502, map[string]string{"error": "The GateNova agent is not responding."})
	}
	vpx := httputil.NewSingleHostReverseProxy(target)
	vpx.Transport, vpx.ErrorHandler, vpx.ModifyResponse = tr, px.ErrorHandler, redactResponse
	_, portStr, _ := net.SplitHostPort(opt.Listen)
	initPort, _ := strconv.Atoi(portStr)
	if initPort == 0 {
		initPort = 443
	}
	cs := newCertStore(opt.DataDir)
	s := &Server{
		opt:         opt,
		auth:        NewAuth(opt.DataDir),
		certs:       cs,
		acme:        newACMEManager(opt.DataDir, cs),
		audit:       newAuditLog(opt.DataDir),
		tokens:      newTokenStore(opt.DataDir),
		agent:       &http.Client{Transport: tr, Timeout: 60 * time.Second},
		proxy:       px,
		viewerProxy: vpx,
		httpsPt:     initPort,
		portCh:      make(chan int, 1),
	}
	if err := s.certs.loadInitial(); err != nil {
		slog.Warn("tls cert load", "err", err)
	}
	s.refreshNames()
	go func() {
		for range time.Tick(5 * time.Second) {
			s.refreshNames()
		}
	}()
	go s.acme.runLoop(func(info CertInfo, err error) {
		if err != nil {
			s.event("warn", "Automatic TLS certificate renewal failed: "+err.Error())
			s.audit.record(AuditEntry{User: "system", Via: "acme", Action: "acme_renew", Outcome: "error", Detail: err.Error()})
		} else {
			s.event("success", "TLS certificate renewed automatically for "+info.Subject)
			s.audit.record(AuditEntry{User: "system", Via: "acme", Action: "acme_renew", Outcome: "ok", Detail: info.Subject})
		}
	})
	return s
}

// refreshNames learns GateNova's host/domain name, LAN addresses, and HTTPS port from the agent.
func (s *Server) refreshNames() {
	names := map[string]bool{"localhost": true}
	var hostname string
	if h, err := os.Hostname(); err == nil && h != "" {
		hostname = strings.ToLower(h)
		names[hostname] = true
	}
	var certDNS []string
	var certIPs []net.IP
	req, _ := http.NewRequest(http.MethodGet, "http://agent/v1/state", nil)
	if resp, err := s.agent.Do(req); err == nil {
		var st struct {
			Running struct {
				System     struct{ Hostname, Domain string }
				Management struct {
					HTTPSPort int `json:"https_port"`
				}
				LANs []struct {
					Address string `json:"address"`
				} `json:"lans"`
				HA struct {
					Enabled    bool `json:"enabled"`
					VirtualIPs []struct {
						Address string `json:"address"`
					} `json:"virtual_ips"`
				} `json:"ha"`
			}
		}
		if json.NewDecoder(resp.Body).Decode(&st) == nil {
			if st.Running.System.Hostname != "" {
				h := strings.ToLower(st.Running.System.Hostname)
				hostname = h
				names[h] = true
				certDNS = append(certDNS, h)
				if st.Running.System.Domain != "" {
					fqdn := h + "." + strings.ToLower(st.Running.System.Domain)
					names[fqdn] = true
					certDNS = append(certDNS, fqdn)
				}
			}
			certDNS = append(certDNS, "localhost")
			for _, l := range st.Running.LANs {
				if p, err := netip.ParsePrefix(l.Address); err == nil {
					certIPs = append(certIPs, net.IP(p.Addr().AsSlice()))
				}
			}
			if st.Running.HA.Enabled {
				for _, vip := range st.Running.HA.VirtualIPs {
					if p, err := netip.ParsePrefix(vip.Address); err == nil {
						certIPs = append(certIPs, net.IP(p.Addr().AsSlice()))
					}
				}
			}
			// No 127.0.0.1: "localhost" covers local use, and a certificate
			// made by 1.2.0 lacks it, so asking for it would replace every
			// certificate on update and make browsers ask again.
			if len(certIPs) > 0 {
				if s.certs != nil {
					if err := s.certs.syncSelfSigned(hostname, certDNS, certIPs); err != nil {
						slog.Warn("tls self-signed sync", "err", err)
					}
				}
			}
			if p := st.Running.Management.HTTPSPort; p > 0 && p <= 65535 && s.opt.AutoPort && !s.opt.Dev {
				s.httpsMu.Lock()
				changed := p != s.httpsPt
				if changed {
					s.httpsPt = p
				}
				s.httpsMu.Unlock()
				if changed {
					select {
					case s.portCh <- p:
					default:
					}
				}
			}
		}
		resp.Body.Close()
	}
	s.namesMu.Lock()
	s.names = names
	s.namesMu.Unlock()
}

func (s *Server) activeHTTPSPort() int {
	s.httpsMu.RLock()
	p := s.httpsPt
	s.httpsMu.RUnlock()
	return p
}

// hostAllowed blocks DNS rebinding: a page on some other domain that has
// been made to resolve to the router must not be able to talk to the UI.
// Only IP literals, the router's own names, and SANs on an installed custom
// TLS certificate are accepted.
func (s *Server) hostAllowed(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(strings.ToLower(host), "[]"), ".")
	if host == "" {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if s.certs != nil && s.certs.hostMatchesCustomSAN(host) {
		return true
	}
	s.namesMu.RLock()
	defer s.namesMu.RUnlock()
	return s.names[host]
}

// allowed lists the agent endpoints the browser may reach. Hooks and
// event injection are agent-local only.
func allowed(method, path string) bool {
	p := strings.TrimPrefix(path, "/api")
	switch {
	case strings.HasPrefix(p, "/v1/hook"):
		return false
	case p == "/v1/events" && method != http.MethodGet:
		return false
	}
	for _, pre := range []string{"/v1/state", "/v1/candidate", "/v1/discard", "/v1/apply", "/v1/confirm", "/v1/revert", "/v1/reapply",
		"/v1/history", "/v1/status", "/v1/traffic", "/v1/devices", "/v1/events", "/v1/exposure", "/v1/nics", "/v1/wans/",
		"/v1/diag/", "/v1/firewall/", "/v1/dns/", "/v1/ha/", "/v1/system/", "/v1/wireguard", "/v1/upnp", "/v1/ddns", "/v1/notify/"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// adminTLS is the web interface's TLS. Key exchange is left to Go's
// defaults, which put the post-quantum hybrid X25519MLKEM768 first: a
// recorded session stays private even against a future quantum computer.
// TestAdminTLSIsPostQuantum keeps it so.
func adminTLS(get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{GetCertificate: get, MinVersion: tls.VersionTLS12}
}

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /api/auth", s.handleAuthState)
	m.HandleFunc("POST /api/auth/setup", s.handleSetup)
	m.HandleFunc("POST /api/auth/login", s.handleLogin)
	m.HandleFunc("POST /api/auth/login/code", s.handleLoginCode)
	m.HandleFunc("POST /api/auth/logout", s.handleLogout)
	m.HandleFunc("POST /api/auth/password", s.requireAuth(s.handleChangePassword))
	m.HandleFunc("POST /api/auth/totp/start", s.requireAuth(s.handleTOTPStart))
	m.HandleFunc("POST /api/auth/totp/enable", s.requireAuth(s.handleTOTPEnable))
	m.HandleFunc("POST /api/auth/totp/disable", s.requireAuth(s.handleTOTPDisable))
	m.HandleFunc("GET /api/auth/ssh-keys", s.requireAdmin(s.handleSSHKeys))
	m.HandleFunc("POST /api/auth/ssh-keys", s.requireAdmin(s.handleSSHKeyAdd))
	m.HandleFunc("DELETE /api/auth/ssh-keys", s.requireAdmin(s.handleSSHKeyRemove))
	m.HandleFunc("GET /api/auth/users", s.requireAdmin(s.handleUsers))
	m.HandleFunc("POST /api/auth/users", s.requireAdmin(s.handleUserCreate))
	m.HandleFunc("PUT /api/auth/users/{name}", s.requireAdmin(s.handleUserUpdate))
	m.HandleFunc("DELETE /api/auth/users/{name}", s.requireAdmin(s.handleUserDelete))
	m.HandleFunc("GET /api/auth/tls", s.requireAuth(s.handleTLSGet))
	m.HandleFunc("PUT /api/auth/tls", s.requireAdmin(s.handleTLSSet))
	m.HandleFunc("DELETE /api/auth/tls", s.requireAdmin(s.handleTLSReset))
	m.HandleFunc("GET /api/auth/acme", s.requireAdmin(s.handleACMEGet))
	m.HandleFunc("PUT /api/auth/acme", s.requireAdmin(s.handleACMESet))
	m.HandleFunc("POST /api/auth/acme/renew", s.requireAdmin(s.handleACMERenew))
	m.HandleFunc("GET /api/auth/audit", s.requireAuth(s.handleAudit))
	m.HandleFunc("GET /api/auth/tokens", s.requireAdmin(s.handleTokens))
	m.HandleFunc("POST /api/auth/tokens", s.requireAdmin(s.handleTokenCreate))
	m.HandleFunc("DELETE /api/auth/tokens/{id}", s.requireAdmin(s.handleTokenRevoke))
	m.HandleFunc("GET /metrics", s.requireAuth(s.handleMetrics))
	m.HandleFunc("/api/v1/", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		// Only canonical, unescaped paths are relayed, so what the allow-list
		// sees is exactly what the agent routes.
		if r.URL.RawPath != "" || path.Clean(r.URL.Path) != r.URL.Path {
			writeJSON(w, 400, map[string]string{"error": "bad path"})
			return
		}
		if !allowed(r.Method, r.URL.Path) {
			writeJSON(w, 404, map[string]string{"error": "not found"})
			return
		}
		acct := accountOf(r)
		// Ephemeral DNS query logs contain sensitive client browsing data:
		// strictly admin-only for viewing, starting, and stopping.
		if (r.URL.Path == "/api/v1/dns/querylog" || strings.HasPrefix(r.URL.Path, "/api/v1/dns/querylog/")) && acct.Role != RoleAdmin {
			writeJSON(w, 403, map[string]string{"error": "Only administrators can view or control the DNS query log."})
			return
		}
		if acct.Role != RoleAdmin && r.Method != http.MethodGet &&
			(!strings.HasPrefix(r.URL.Path, "/api/v1/diag/") || r.URL.Path == "/api/v1/diag/capture" || r.URL.Path == "/api/v1/diag/states/kill") &&
			r.URL.Path != "/api/v1/firewall/test" &&
			r.URL.Path != "/api/v1/dns/filter/why" {
			writeJSON(w, 403, map[string]string{"error": "Your account can view settings but not change them."})
			return
		}
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/api")
		r.Header.Del("Cookie")
		r.Header.Set("X-GateNova-User", acct.Name)
		if acct.Role != RoleAdmin {
			s.viewerProxy.ServeHTTP(w, r)
			return
		}
		origPath := r.URL.Path
		// Starting the DNS query log requires an immutable, fsynced audit log
		// entry to succeed on disk BEFORE capture begins.
		queryLogDetail := ""
		if r.Method == http.MethodPost && origPath == "/v1/dns/querylog" {
			rawBody, err := io.ReadAll(io.LimitReader(r.Body, 4096))
			if err != nil {
				writeJSON(w, 400, map[string]string{"error": "bad request"})
				return
			}
			var q struct {
				Minutes int  `json:"minutes"`
				FullIP  bool `json:"full_ip"`
			}
			if json.Unmarshal(rawBody, &q) != nil {
				writeJSON(w, 400, map[string]string{"error": "bad request"})
				return
			}
			switch q.Minutes {
			case 15, 60, 360, 1440:
			default:
				writeJSON(w, 400, map[string]string{"error": "duration must be 15, 60, 360, or 1440 minutes"})
				return
			}
			queryLogDetail = fmt.Sprintf("minutes=%d full_ip=%t", q.Minutes, q.FullIP)
			if err := s.recordAuditRequired(r, acct, "dns_querylog_start", "ok", queryLogDetail); err != nil {
				writeJSON(w, 500, map[string]string{"error": "Cannot start DNS query log because the audit log could not be saved: " + err.Error()})
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(rawBody))
			r.ContentLength = int64(len(rawBody))
		}
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		s.proxy.ServeHTTP(rec, r)
		// The audit log records what the router answered, not just that
		// someone asked.
		result := "ok"
		if rec.code >= 400 {
			result = "error"
		}
		if r.Method == http.MethodPost && origPath == "/v1/dns/querylog" && rec.code >= 400 {
			s.recordAudit(r, acct, "dns_querylog_start", "error", queryLogDetail)
		}
		if r.Method == http.MethodDelete && origPath == "/v1/dns/querylog" {
			s.recordAudit(r, acct, "dns_querylog_stop", result, "")
		}
		if r.Method == http.MethodPost {
			switch {
			case origPath == "/v1/dns/cache/clear":
				s.recordAudit(r, acct, "dns_cache_cleared", result, "")
			case origPath == "/v1/dns/filter/refresh":
				s.recordAudit(r, acct, "dns_filter_refresh", result, "")
			case origPath == "/v1/apply" || origPath == "/v1/confirm" || origPath == "/v1/revert" || origPath == "/v1/reapply":
				s.recordAudit(r, acct, "config_"+strings.TrimPrefix(origPath, "/v1/"), result, "")
				go s.refreshNames()
			case strings.HasPrefix(origPath, "/v1/history/") && strings.HasSuffix(origPath, "/restore"):
				s.recordAudit(r, acct, "history_restore", result, origPath)
			case origPath == "/v1/system/backup/export":
				s.recordAudit(r, acct, "backup_export", result, "")
			case origPath == "/v1/system/backup/restore":
				s.recordAudit(r, acct, "backup_restore", result, "")
			case origPath == "/v1/events/clear":
				s.recordAudit(r, acct, "events_cleared", result, "")
			case strings.HasPrefix(origPath, "/v1/wans/"):
				id, act, _ := strings.Cut(strings.TrimPrefix(origPath, "/v1/wans/"), "/")
				switch act {
				case "disconnect", "connect", "reconnect":
					s.recordAudit(r, acct, "wan_"+act, result, id)
				}
			case origPath == "/v1/devices/pause":
				s.recordAudit(r, acct, "internet_paused", result, "")
			case origPath == "/v1/devices/resume":
				s.recordAudit(r, acct, "internet_resumed", result, "")
			case origPath == "/v1/devices/wake":
				s.recordAudit(r, acct, "device_wake", result, "")
			case origPath == "/v1/firewall/log/clear":
				s.recordAudit(r, acct, "firewall_log_cleared", result, "")
			case origPath == "/v1/firewall/stats/reset":
				s.recordAudit(r, acct, "firewall_counters_reset", result, "")
			case origPath == "/v1/firewall/feeds/refresh":
				s.recordAudit(r, acct, "threat_feeds_refresh", result, "")
			case origPath == "/v1/firewall/countries/refresh":
				s.recordAudit(r, acct, "country_lists_refresh", result, "")
			case origPath == "/v1/system/reset-failed":
				s.recordAudit(r, acct, "service_reset", result, "")
			case origPath == "/v1/system/reboot":
				s.recordAudit(r, acct, "system_reboot", result, "")
			case origPath == "/v1/system/update" || origPath == "/v1/system/update/staged":
				s.recordAudit(r, acct, "system_update", result, origPath)
			case origPath == "/v1/diag/capture":
				s.recordAudit(r, acct, "packet_capture", result, "")
			case origPath == "/v1/diag/states/kill":
				s.recordAudit(r, acct, "state_kill", result, "")
			case origPath == "/v1/ha/sync":
				s.recordAudit(r, acct, "ha_sync", result, "")
			case origPath == "/v1/ha/failover":
				s.recordAudit(r, acct, "ha_failover", result, "")
			case origPath == "/v1/ha/resume":
				s.recordAudit(r, acct, "ha_resume", result, "")
			}
		}
	}))
	m.Handle("/", s.static())
	return securityHeaders(s.checkHost(m))
}

func (s *Server) checkHost(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.opt.Dev && !s.hostAllowed(r.Host) {
			http.Error(w, "GateNova can only be reached by its IP address or its own name.", http.StatusMisdirectedRequest)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Server) static() http.Handler {
	if s.opt.Static == nil {
		return http.NotFoundHandler()
	}
	files := http.FileServerFS(s.opt.Static)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" {
			p = "index.html"
		}
		if _, err := fs.Stat(s.opt.Static, p); err != nil {
			// Client-side routes fall back to the app shell.
			r.URL.Path = "/"
			p = "index.html"
		}
		if strings.HasPrefix(p, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.ServeHTTP(w, r)
	})
}

type ctxKey struct{}

func accountOf(r *http.Request) Account {
	a, _ := r.Context().Value(ctxKey{}).(Account)
	return a
}

// requireAuth checks either a scoped Bearer API token or a browser session
// cookie (with the CSRF header on state-changing cookie requests).
func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "Bearer ") {
			acct, ok := s.tokens.Verify(strings.TrimSpace(strings.TrimPrefix(authz, "Bearer ")))
			if !ok {
				writeJSON(w, 401, map[string]string{"error": "Invalid or revoked API token."})
				return
			}
			next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, acct)))
			return
		}
		c, err := r.Cookie(cookieName)
		var acct Account
		ok := false
		if err == nil {
			acct, ok = s.auth.Session(c.Value)
		}
		if !ok {
			writeJSON(w, 401, map[string]string{"error": "Please sign in."})
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("X-GateNova") != "1" {
			writeJSON(w, 403, map[string]string{"error": "Missing request header."})
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, acct)))
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if accountOf(r).Role != RoleAdmin {
			writeJSON(w, 403, map[string]string{"error": "Administrator access is required."})
			return
		}
		next(w, r)
	})
}

// secretKeys are blanked for read-only accounts wherever they appear.
var secretKeys = map[string]bool{
	"password":      true,
	"private_key":   true,
	"preshared_key": true,
	"shared_secret": true,
	"token":         true,
	"url":           true,
	"path":          true,
}

func redactDoHURL(s string) string {
	if !strings.HasPrefix(s, "https://") {
		return s
	}
	if i := strings.Index(s[len("https://"):], "/"); i >= 0 {
		prefix := s[:len("https://")+i]
		if rest := s[len("https://")+i:]; rest != "" && rest != "/" && rest != "/dns-query" {
			return prefix + "/(hidden)"
		}
	}
	return s
}

func redact(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if s, ok := val.(string); ok && secretKeys[k] && s != "" {
				x[k] = "(hidden)"
			} else if k == "custom_lists" {
				if list, ok := val.([]any); ok {
					for i, item := range list {
						if str, ok := item.(string); ok {
							list[i] = redactListURL(str)
						}
					}
				}
				x[k] = val
			} else if k == "encrypted" {
				if m, ok := val.(map[string]any); ok {
					if sv, ok := m["servers"].([]any); ok {
						for i, item := range sv {
							if str, ok := item.(string); ok {
								sv[i] = redactDoHURL(str)
							}
						}
					}
				}
				x[k] = redact(val)
			} else {
				x[k] = redact(val)
			}
		}
	case []any:
		for i := range x {
			x[i] = redact(x[i])
		}
	}
	return v
}

func redactListURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return raw
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" {
		return u.Scheme + "://" + u.Host + "/(hidden)"
	}
	return u.Scheme + "://" + u.Host
}

func redactResponse(res *http.Response) error {
	if !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		return nil
	}
	const maxRedactBytes = 32 << 20
	b, err := io.ReadAll(io.LimitReader(res.Body, maxRedactBytes+1))
	res.Body.Close()
	if err != nil {
		return err
	}
	var v any
	if len(b) > maxRedactBytes || json.Unmarshal(b, &v) != nil {
		// Fail closed so unredacted secrets are never returned to read-only accounts.
		b = []byte(`{"error":"Response could not be redacted."}`)
		res.StatusCode = http.StatusBadGateway
	} else {
		b, _ = json.Marshal(redact(v))
	}
	res.Body = io.NopCloser(bytes.NewReader(b))
	res.ContentLength = int64(len(b))
	res.Header.Set("Content-Length", strconv.Itoa(len(b)))
	return nil
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeN(w, r, v, 4096)
}

// decodeN reads exactly one JSON value of at most limit bytes. Unknown
// fields are allowed: pages send back read-only fields they were given
// (has_token), and a page from before an update may still be open.
func decodeN(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	err := dec.Decode(v)
	if err == nil && dec.Decode(&struct{}{}) != io.EOF {
		err = errors.New("more than one JSON value")
	}
	var tooBig *http.MaxBytesError
	switch {
	case err == nil:
		return true
	case errors.As(err, &tooBig):
		writeJSON(w, 413, map[string]string{"error": "Request too large."})
	default:
		writeJSON(w, 400, map[string]string{"error": "bad request"})
	}
	return false
}

func needHeader(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-GateNova") != "1" {
		writeJSON(w, 403, map[string]string{"error": "Missing request header."})
		return false
	}
	return true
}

func (s *Server) handleAuthState(w http.ResponseWriter, r *http.Request) {
	var user *Account
	if c, err := r.Cookie(cookieName); err == nil {
		if a, ok := s.auth.Session(c.Value); ok {
			a.IP = clientIP(r)
			user = &a
		}
	}
	writeJSON(w, 200, map[string]any{"setup_required": s.auth.SetupRequired(), "authenticated": user != nil, "user": user})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if !needHeader(w, r) {
		return
	}
	if !s.auth.SetupRequired() {
		writeJSON(w, 409, map[string]string{"error": ErrAlreadySetUp.Error()})
		return
	}
	var body struct{ Username, Password string }
	if !decode(w, r, &body) {
		return
	}
	if body.Username == "" {
		body.Username = "admin"
	}
	if err := s.auth.SetupFirst(body.Username, body.Password); err != nil {
		code := 400
		if errors.Is(err, ErrAlreadySetUp) {
			code = 409
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	name := normName(body.Username)
	s.audit.record(AuditEntry{User: name, Role: RoleAdmin, IP: clientIP(r), Via: "web", Action: "setup", Outcome: "ok"})
	s.event("success", "Admin account "+name+" created from "+clientIP(r))
	s.startSession(w, r, name)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !needHeader(w, r) {
		return
	}
	var body struct{ Username, Password string }
	if !decode(w, r, &body) {
		return
	}
	if body.Username == "" {
		body.Username = "admin"
	}
	ip := clientIP(r)
	acct, err := s.auth.Check(body.Username, body.Password, ip)
	if err != nil {
		s.audit.record(AuditEntry{User: normName(body.Username), IP: ip, Via: "web", Action: "login", Outcome: "denied", Detail: err.Error()})
		if errors.Is(err, ErrBadPassword) {
			s.eventKind("warn", "Failed sign-in from "+ip, "login_failed", ip)
		}
		code := 401
		if errors.Is(err, ErrLocked) {
			code = 429
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	if acct.TOTP {
		writeJSON(w, 200, map[string]any{"authenticated": false, "code_required": true, "ticket": s.auth.NewTicket(acct.Name, ip)})
		return
	}
	s.audit.record(AuditEntry{User: acct.Name, Role: acct.Role, IP: ip, Via: "web", Action: "login", Outcome: "ok"})
	s.event("info", acct.Name+" signed in from "+ip)
	s.startSession(w, r, acct.Name)
}

func (s *Server) handleLoginCode(w http.ResponseWriter, r *http.Request) {
	if !needHeader(w, r) {
		return
	}
	var body struct{ Ticket, Code string }
	if !decode(w, r, &body) {
		return
	}
	ip := clientIP(r)
	acct, err := s.auth.VerifyTicket(body.Ticket, body.Code, ip)
	if err != nil {
		s.audit.record(AuditEntry{IP: ip, Via: "web", Action: "login_totp", Outcome: "denied", Detail: err.Error()})
		if errors.Is(err, ErrBadCode) {
			s.eventKind("warn", "Failed two-step code from "+ip, "login_failed", ip)
		}
		code := 401
		if errors.Is(err, ErrLocked) {
			code = 429
		}
		writeJSON(w, code, map[string]string{"error": err.Error() + ". Sign in again."})
		return
	}
	s.audit.record(AuditEntry{User: acct.Name, Role: acct.Role, IP: ip, Via: "web", Action: "login", Outcome: "ok", Detail: "two-step"})
	s.event("info", acct.Name+" signed in from "+ip+" (two-step)")
	s.startSession(w, r, acct.Name)
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, name string) {
	tok := s.auth.NewSession(name, clientIP(r))
	s.auth.RecordLogin(name)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, Secure: !s.opt.Dev, SameSite: http.SameSiteStrictMode})
	acct, _ := s.auth.Account(name)
	acct.IP = clientIP(r)
	writeJSON(w, 200, map[string]any{"authenticated": true, "user": acct})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !needHeader(w, r) {
		return
	}
	if c, err := r.Cookie(cookieName); err == nil {
		s.auth.EndSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: !s.opt.Dev, SameSite: http.SameSiteStrictMode})
	writeJSON(w, 200, map[string]bool{"authenticated": false})
}

// confirmPassword re-checks the signed-in user's password for sensitive
// changes to their own account.
func (s *Server) confirmPassword(w http.ResponseWriter, r *http.Request, pw string) bool {
	if _, err := s.auth.Check(accountOf(r).Name, pw, clientIP(r)); err != nil {
		if errors.Is(err, ErrLocked) {
			writeJSON(w, 429, map[string]string{"error": ErrLocked.Error()})
			return false
		}
		writeJSON(w, 400, map[string]string{"error": "Current password is incorrect."})
		return false
	}
	return true
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var body struct{ Current, New string }
	if !decode(w, r, &body) || !s.confirmPassword(w, r, body.Current) {
		return
	}
	name := accountOf(r).Name
	if err := s.auth.ChangePassword(name, body.New); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, accountOf(r), "password_change", "ok", "")
	s.event("info", "Password changed for "+name)
	s.startSession(w, r, name)
}

func (s *Server) handleTOTPStart(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	secret, uri, err := s.auth.StartTOTP(accountOf(r).Name, strings.Trim(host, "[]"))
	if err != nil {
		code := 500
		if errors.Is(err, ErrTOTPAlready) || errors.Is(err, ErrNoUser) {
			code = 400
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]string{"secret": secret, "uri": uri})
}

func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	var body struct{ Code string }
	if !decode(w, r, &body) {
		return
	}
	name := accountOf(r).Name
	codes, err := s.auth.EnableTOTP(name, body.Code)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, accountOf(r), "totp_enable", "ok", "")
	s.event("success", "Two-step verification turned on for "+name)
	writeJSON(w, 200, map[string]any{"recovery": codes})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	var body struct{ Password string }
	if !decode(w, r, &body) || !s.confirmPassword(w, r, body.Password) {
		return
	}
	name := accountOf(r).Name
	if err := s.auth.UpdateUser(name, nil, nil, true); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, accountOf(r), "totp_disable", "ok", "")
	s.event("warn", "Two-step verification turned off for "+name)
	s.startSession(w, r, name)
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.auth.Users())
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	var body struct{ Username, Role, Password string }
	if !decode(w, r, &body) {
		return
	}
	if err := s.auth.CreateUser(body.Username, body.Role, body.Password); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, accountOf(r), "user_create", "ok", normName(body.Username)+" ("+body.Role+")")
	s.event("info", accountOf(r).Name+" created account "+normName(body.Username)+" ("+body.Role+")")
	writeJSON(w, 200, s.auth.Users())
}

func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Role      *string `json:"role"`
		Password  *string `json:"password"`
		ResetTOTP bool    `json:"reset_totp"`
	}
	if !decode(w, r, &body) {
		return
	}
	name := r.PathValue("name")
	if err := s.auth.UpdateUser(name, body.Role, body.Password, body.ResetTOTP); err != nil {
		code := 400
		if errors.Is(err, ErrNoUser) {
			code = 404
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, accountOf(r), "user_update", "ok", name)
	s.event("info", accountOf(r).Name+" changed account "+name)
	writeJSON(w, 200, s.auth.Users())
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == accountOf(r).Name {
		writeJSON(w, 400, map[string]string{"error": "You cannot delete the account you are signed in with."})
		return
	}
	if err := s.auth.DeleteUser(name); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, accountOf(r), "user_delete", "ok", name)
	s.event("info", accountOf(r).Name+" deleted account "+name)
	writeJSON(w, 200, s.auth.Users())
}

func (s *Server) handleTLSGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.certs.info())
}

func (s *Server) handleTLSSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
	}
	if !decodeN(w, r, &body, 2*maxPEMSize+4096) {
		return
	}
	info, err := s.certs.install([]byte(body.Cert), []byte(body.Key))
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, accountOf(r), "tls_install", "ok", info.Subject)
	s.event("success", fmt.Sprintf("%s installed custom TLS certificate (%s)", accountOf(r).Name, info.Subject))
	writeJSON(w, 200, info)
}

func (s *Server) handleTLSReset(w http.ResponseWriter, r *http.Request) {
	info, err := s.certs.reset()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, accountOf(r), "tls_reset", "ok", "self-signed")
	s.event("info", accountOf(r).Name+" reset HTTPS certificate to self-signed")
	writeJSON(w, 200, info)
}

func (s *Server) handleACMEGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.acme.view())
}

func (s *Server) handleACMESet(w http.ResponseWriter, r *http.Request) {
	var body ACMEConfig
	if !decode(w, r, &body) {
		return
	}
	v, err := s.acme.update(body)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, accountOf(r), "acme_config", "ok", v.Domain)
	writeJSON(w, 200, v)
}

func (s *Server) handleACMERenew(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	info, err := s.acme.Renew(ctx)
	if err != nil {
		s.recordAudit(r, accountOf(r), "acme_renew", "error", err.Error())
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, accountOf(r), "acme_renew", "ok", info.Subject)
	s.event("success", fmt.Sprintf("%s issued ACME TLS certificate for %s", accountOf(r).Name, info.Subject))
	writeJSON(w, 200, map[string]any{"cert": info, "acme": s.acme.view()})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list := s.audit.list(limit, r.URL.Query().Get("q"))
	if r.URL.Query().Get("meta") == "1" { // the web interface; tokens get the bare list
		writeJSON(w, 200, map[string]any{"entries": list, "unsaved": s.audit.unsaved()})
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) handleTokens(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.tokens.List())
}

func (s *Server) handleTokenCreate(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		writeJSON(w, 403, map[string]string{"error": "API tokens can only be created from an interactive web session."})
		return
	}
	var body struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Role == "" {
		body.Role = RoleViewer
	}
	acct := accountOf(r)
	item, secret, err := s.tokens.Create(body.Name, body.Role, acct.Name)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, acct, "token_create", "ok", item.Name+" ("+item.Role+")")
	s.event("info", fmt.Sprintf("%s created API token %q (%s)", acct.Name, item.Name, item.Role))
	writeJSON(w, 200, map[string]any{"token": secret, "item": item, "tokens": s.tokens.List()})
}

func (s *Server) handleTokenRevoke(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		writeJSON(w, 403, map[string]string{"error": "API tokens can only be revoked from an interactive web session."})
		return
	}
	acct := accountOf(r)
	name, err := s.tokens.Revoke(r.PathValue("id"))
	if err != nil {
		writeJSON(w, 404, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, acct, "token_revoke", "ok", name)
	s.event("info", fmt.Sprintf("%s revoked API token %q", acct.Name, name))
	writeJSON(w, 200, s.tokens.List())
}

func (s *Server) recordAudit(r *http.Request, acct Account, action, outcome, detail string) {
	via := "web"
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		via = "token"
	}
	s.audit.record(AuditEntry{
		User:    acct.Name,
		Role:    acct.Role,
		IP:      clientIP(r),
		Via:     via,
		Action:  action,
		Outcome: outcome,
		Detail:  detail,
	})
}

func (s *Server) recordAuditRequired(r *http.Request, acct Account, action, outcome, detail string) error {
	via := "web"
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		via = "token"
	}
	return s.audit.recordRequired(AuditEntry{
		User:    acct.Name,
		Role:    acct.Role,
		IP:      clientIP(r),
		Via:     via,
		Action:  action,
		Outcome: outcome,
		Detail:  detail,
	})
}

func (s *Server) event(level, text string) { s.eventKind(level, text, "", "") }

// eventKind reports an event the agent may also notify about.
func (s *Server) eventKind(level, text, kind, ip string) {
	b, _ := json.Marshal(map[string]string{"level": level, "text": text, "kind": kind, "ip": ip})
	req, _ := http.NewRequest(http.MethodPost, "http://agent/v1/events", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if resp, err := s.agent.Do(req); err == nil {
		resp.Body.Close()
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// ListenAndServe runs HTTPS (or plain HTTP in dev mode) plus the optional
// HTTP-to-HTTPS redirect.
func (s *Server) ListenAndServe() error {
	h := s.Handler()
	if s.opt.Dev {
		srv := &http.Server{Addr: s.opt.Listen, Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
		slog.Info("web UI (dev, plain HTTP)", "addr", s.opt.Listen)
		return srv.ListenAndServe()
	}
	if s.certs.cert == nil {
		if err := s.certs.loadInitial(); err != nil {
			return err
		}
	}
	tlsCfg := adminTLS(s.certs.getCertificate)
	if s.opt.HTTPListen != "" {
		go func() {
			redirect := s.checkHost(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				host := r.Host
				if h, _, err := net.SplitHostPort(host); err == nil {
					host = h
				}
				host = strings.Trim(host, "[]")
				port := s.activeHTTPSPort()
				if port != 0 && port != 443 {
					host = net.JoinHostPort(host, strconv.Itoa(port))
				} else if strings.Contains(host, ":") {
					host = "[" + host + "]"
				}
				http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusTemporaryRedirect)
			}))
			rs := &http.Server{
				Addr:              s.opt.HTTPListen,
				Handler:           redirect,
				ReadHeaderTimeout: 5 * time.Second,
				ReadTimeout:       10 * time.Second,
				WriteTimeout:      10 * time.Second,
				IdleTimeout:       30 * time.Second,
			}
			if err := rs.ListenAndServe(); err != nil {
				slog.Warn("http redirect", "err", err)
			}
		}()
	}
	bindHost, _, _ := net.SplitHostPort(s.opt.Listen)
	addr := s.opt.Listen
	if s.opt.AutoPort {
		addr = net.JoinHostPort(bindHost, strconv.Itoa(s.activeHTTPSPort()))
	}
	for {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		srv := &http.Server{Addr: addr, Handler: h, TLSConfig: tlsCfg, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
		errCh := make(chan error, 1)
		slog.Info("web UI", "addr", addr)
		go func() {
			errCh <- srv.Serve(tls.NewListener(ln, tlsCfg))
		}()
		select {
		case err := <-errCh:
			if !errors.Is(err, http.ErrServerClosed) {
				return err
			}
		case nextPort := <-s.portCh:
			nextAddr := net.JoinHostPort(bindHost, strconv.Itoa(nextPort))
			if nextAddr == addr {
				continue
			}
			// Keep the previous port alive briefly so the in-flight apply reply finishes.
			oldSrv := srv
			go func() {
				time.Sleep(3 * time.Second)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = oldSrv.Shutdown(ctx)
			}()
			addr = nextAddr
		}
	}
}

func writeFileSync(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// statusRecorder remembers the status code a handler wrote. Unwrap lets
// http.ResponseController reach the underlying writer for flushing.
type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.code = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
