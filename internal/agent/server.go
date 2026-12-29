package agent

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

// Serve exposes the agent on a Unix socket readable by the API's group.
// Every request is structured JSON; nothing here runs caller-supplied
// commands.
func (a *Agent) Serve(socket string, gid int) error {
	_ = os.Remove(socket)
	_ = os.MkdirAll(dirOf(socket), 0o755)
	// Create the socket without world access from the first instant.
	old := syscall.Umask(0o117)
	ln, err := net.Listen("unix", socket)
	syscall.Umask(old)
	if err != nil {
		return err
	}
	if gid >= 0 {
		_ = os.Chown(socket, 0, gid)
	}
	_ = os.Chmod(socket, 0o660)
	srv := &http.Server{Handler: a.Handler(), ReadHeaderTimeout: 5 * time.Second}
	return srv.Serve(ln)
}

func (a *Agent) Handler() http.Handler {
	m := http.NewServeMux()

	m.HandleFunc("GET /v1/state", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, a.State()) })
	// Reject stale requests before decoding uploads or reading history.
	// editResponse checks again after the potentially slow read.
	stale := func(w http.ResponseWriter, r *http.Request) bool {
		a.mu.Lock()
		ok := a.matchesLocked(r, false)
		a.mu.Unlock()
		if !ok {
			writeErr(w, 409, errDraftChanged)
		}
		return !ok
	}
	save := func(w http.ResponseWriter, r *http.Request, c *config.Config) {
		a.editResponse(w, r, false, func() error { return a.editLocked(c) })
	}
	// This local socket route is outside the web proxy allowlist.
	for _, pattern := range []string{"PUT /v1/candidate", "POST /v1/console-apply"} {
		m.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if pattern == "PUT /v1/candidate" && stale(w, r) {
				return
			}
			var c config.Config
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&c); err != nil {
				writeErr(w, 400, err)
				return
			}
			if pattern == "POST /v1/console-apply" {
				respond(w, a.consoleApply(&c), struct{}{})
				return
			}
			save(w, r, &c)
		})
	}
	m.HandleFunc("POST /v1/discard", func(w http.ResponseWriter, r *http.Request) { a.editResponse(w, r, false, a.discardLocked) })
	m.HandleFunc("POST /v1/apply", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		if !a.matchesLocked(r, false) {
			a.mu.Unlock()
			writeErr(w, 409, errDraftChanged)
			return
		}
		res, err := a.applyAsLocked(sanitize(r.Header.Get("X-GateNova-User")))
		a.mu.Unlock()
		switch {
		case errors.Is(err, ErrNoChanges), errors.Is(err, ErrConfirmPending):
			writeErr(w, 409, err)
		case err != nil:
			writeErr(w, 500, err)
		default:
			writeJSON(w, 200, res)
		}
	})
	m.HandleFunc("POST /v1/confirm", func(w http.ResponseWriter, r *http.Request) { a.editResponse(w, r, true, a.confirmLocked) })
	m.HandleFunc("POST /v1/revert", func(w http.ResponseWriter, r *http.Request) {
		a.editResponse(w, r, true, func() error { return a.revertLocked("Changes reverted") })
	})
	m.HandleFunc("POST /v1/reapply", func(w http.ResponseWriter, r *http.Request) {
		err := a.Reapply(sanitize(r.Header.Get("X-GateNova-User")))
		if errors.Is(err, ErrConfirmPending) {
			writeErr(w, 409, err)
			return
		}
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, a.State())
	})
	m.HandleFunc("GET /v1/history", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, nonNil(a.History())) })
	m.HandleFunc("GET /v1/history/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		c, err := a.Snapshot(id)
		if err != nil {
			writeErr(w, 404, err)
			return
		}
		writeJSON(w, 200, c)
	})
	m.HandleFunc("POST /v1/history/{id}/restore", func(w http.ResponseWriter, r *http.Request) {
		if stale(w, r) {
			return
		}
		id, _ := strconv.Atoi(r.PathValue("id"))
		c, err := a.Snapshot(id)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		save(w, r, c)
	})

	m.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, a.Status()) })
	// One WAN's line quality: range=24h (5-minute steps) or 7d (hours).
	// Disconnect, connect or reconnect a WAN by hand; not a setting.
	m.HandleFunc("POST /v1/wans/{id}/{action}", func(w http.ResponseWriter, r *http.Request) {
		if err := a.WANAction(r.PathValue("id"), r.PathValue("action"), sanitize(r.Header.Get("X-GateNova-User"))); err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	// Pausing a device's internet takes effect at once; no apply.
	m.HandleFunc("POST /v1/devices/pause", func(w http.ResponseWriter, r *http.Request) {
		var req PauseRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		if err := a.PauseDevice(req, sanitize(r.Header.Get("X-GateNova-User"))); err != nil {
			writeErr(w, 400, err)
			return
		}
		until, _ := a.Paused(req.MAC)
		writeJSON(w, 200, map[string]any{"paused": true, "paused_until": until})
	})
	m.HandleFunc("POST /v1/devices/resume", func(w http.ResponseWriter, r *http.Request) {
		var req PauseRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		if err := a.ResumeDevice(req.MAC, sanitize(r.Header.Get("X-GateNova-User"))); err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, 200, map[string]bool{"paused": false})
	})
	// Wake-on-LAN: a packet sent now; nothing is kept.
	m.HandleFunc("POST /v1/devices/wake", func(w http.ResponseWriter, r *http.Request) {
		var req WakeRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		lan, err := a.WakeDevice(req, sanitize(r.Header.Get("X-GateNova-User")))
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "lan": lan})
	})
	m.HandleFunc("GET /v1/status/wan-quality", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		rng := q.Get("range")
		if rng != "" && rng != "24h" && rng != "7d" {
			writeErr(w, 400, fmt.Errorf("range is 24h or 7d, not %q", rng))
			return
		}
		a.mu.Lock()
		cfg := a.running
		a.mu.Unlock()
		id := q.Get("wan")
		if cfg.FindWAN(id) == nil {
			writeErr(w, 404, fmt.Errorf("no WAN %q", id))
			return
		}
		loc, err := time.LoadLocation(cfg.System.Timezone)
		if err != nil {
			loc = time.UTC
		}
		writeJSON(w, 200, a.quality.History(id, rng == "7d", time.Now(), loc))
	})
	m.HandleFunc("GET /v1/traffic", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, nonNil(a.stats.Traffic(r.URL.Query().Get("window"))))
	})
	m.HandleFunc("GET /v1/devices", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, nonNil(a.DevicesWithUsage()))
	})
	// One device's traffic by hour and by day; mac, ip or both.
	m.HandleFunc("GET /v1/devices/usage", func(w http.ResponseWriter, r *http.Request) {
		mac, ip := strings.ToLower(r.URL.Query().Get("mac")), r.URL.Query().Get("ip")
		if _, err := net.ParseMAC(mac); mac != "" && err != nil {
			writeErr(w, 400, fmt.Errorf("invalid MAC address %q", mac))
			return
		}
		if _, err := netip.ParseAddr(ip); ip != "" && err != nil {
			writeErr(w, 400, fmt.Errorf("invalid IP address %q", ip))
			return
		}
		if mac == "" && ip == "" {
			writeErr(w, 400, errors.New("give the device's mac or ip"))
			return
		}
		writeJSON(w, 200, a.DeviceUsage(mac, ip))
	})
	m.HandleFunc("GET /v1/devices/dns", func(w http.ResponseWriter, r *http.Request) {
		mac := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("mac")))
		lan := strings.TrimSpace(r.URL.Query().Get("lan"))
		if _, err := net.ParseMAC(mac); mac == "" || err != nil {
			writeErr(w, 400, fmt.Errorf("invalid MAC address %q", mac))
			return
		}
		writeJSON(w, 200, a.DeviceDNSActivity(mac, lan))
	})
	m.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if n <= 0 || n > maxEvents {
			n = 50
		}
		writeJSON(w, 200, a.events.List(n))
	})
	m.HandleFunc("POST /v1/events/clear", func(w http.ResponseWriter, r *http.Request) {
		a.events.Clear()
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	m.HandleFunc("POST /v1/events", func(w http.ResponseWriter, r *http.Request) {
		var e struct {
			Level Level  `json:"level"`
			Text  string `json:"text"`
			Kind  string `json:"kind"`
			IP    string `json:"ip"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&e); err != nil {
			writeErr(w, 400, err)
			return
		}
		a.events.Add(e.Level, "%s", e.Text)
		if e.Kind == "login_failed" && net.ParseIP(e.IP) != nil {
			a.mu.Lock()
			cfg := a.running
			a.mu.Unlock()
			a.notify.loginFailed(cfg, e.IP, time.Now())
			go a.flushNotify()
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	m.HandleFunc("GET /v1/exposure", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, a.Exposure()) })
	m.HandleFunc("GET /v1/nics", func(w http.ResponseWriter, r *http.Request) {
		if a.sys.DryRun() {
			writeJSON(w, 200, demoNICs())
			return
		}
		writeJSON(w, 200, nonNil(ListNICs()))
	})

	// Diagnostics
	m.HandleFunc("POST /v1/diag/ping", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Host  string `json:"host"`
			Count int    `json:"count"`
			WAN   string `json:"wan"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		out, err := a.Ping(q.Host, q.Count, q.WAN)
		respond(w, err, map[string]string{"output": out})
	})
	m.HandleFunc("POST /v1/diag/traceroute", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Host string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		out, err := a.Traceroute(q.Host)
		respond(w, err, map[string]string{"output": out})
	})
	m.HandleFunc("POST /v1/diag/lookup", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Name string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		writeJSON(w, 200, a.Lookup(q.Name))
	})
	m.HandleFunc("GET /v1/diag/states", func(w http.ResponseWriter, r *http.Request) {
		rows, total, err := a.States(1000)
		respond(w, err, map[string]any{"rows": rows, "total": total})
	})
	m.HandleFunc("POST /v1/diag/states/kill", func(w http.ResponseWriter, r *http.Request) {
		var q KillStateRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		n, err := a.KillState(q)
		if err == nil {
			if who := r.Header.Get("X-GateNova-User"); who != "" {
				a.events.Add(LevelInfo, "Dropped %d active connection(s) for %s by %s", n, sanitize(q.Src), who)
			}
		}
		respond(w, err, map[string]any{"ok": true, "deleted": n})
	})
	m.HandleFunc("GET /v1/diag/neighbors", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, a.Neighbors()) })
	m.HandleFunc("GET /v1/diag/routes", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"output": a.Routes()})
	})
	m.HandleFunc("POST /v1/diag/capture", func(w http.ResponseWriter, r *http.Request) {
		var q CaptureRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		res, err := a.Capture(q)
		respond(w, err, res)
	})
	m.HandleFunc("POST /v1/notify/test", func(w http.ResponseWriter, r *http.Request) {
		var n config.Notify
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&n); err != nil {
			writeErr(w, 400, err)
			return
		}
		a.mu.Lock()
		check := a.running.Clone()
		a.mu.Unlock()
		check.Notify = n
		check.Normalize()
		if err := check.Validate(); err != nil {
			var ve *config.ValidationError
			if errors.As(err, &ve) {
				writeJSON(w, 422, ve)
				return
			}
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, 200, a.TestNotify(check.Notify))
	})
	m.HandleFunc("GET /v1/upnp", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, a.UPnPMappings()) })
	m.HandleFunc("GET /v1/ddns", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, a.DDNSStatuses()) })
	m.HandleFunc("POST /v1/ddns/{id}/update", func(w http.ResponseWriter, r *http.Request) {
		a.ddnsRun(r.PathValue("id"), true)
		writeJSON(w, 200, a.DDNSStatuses())
	})
	m.HandleFunc("GET /v1/wireguard", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, a.WireGuard()) })
	m.HandleFunc("POST /v1/wireguard/keys", func(w http.ResponseWriter, r *http.Request) {
		k, err := NewWGKeys()
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, k)
	})
	m.HandleFunc("GET /v1/firewall/log", func(w http.ResponseWriter, r *http.Request) {
		es := a.FirewallLog(200)
		if r.URL.Query().Get("countries") == "1" {
			a.markCountries(es)
		}
		writeJSON(w, 200, es)
	})
	m.HandleFunc("POST /v1/firewall/log/clear", func(w http.ResponseWriter, r *http.Request) {
		a.ClearFirewallLog()
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	m.HandleFunc("GET /v1/firewall/stats", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		cfg := a.running
		a.mu.Unlock()
		st := a.stats.FirewallStats(a.sys, cfg)
		st.Schedules = a.ScheduledRules()
		writeJSON(w, 200, st)
	})
	m.HandleFunc("POST /v1/firewall/stats/reset", func(w http.ResponseWriter, r *http.Request) {
		err := a.stats.ResetFirewallStats(a.sys)
		if err == nil {
			if who := r.Header.Get("X-GateNova-User"); who != "" {
				a.events.Add(LevelInfo, "Firewall rule counters reset by %s", who)
			} else {
				a.events.Add(LevelInfo, "Firewall rule counters reset")
			}
		}
		respond(w, err, map[string]bool{"ok": true})
	})
	m.HandleFunc("POST /v1/firewall/test", func(w http.ResponseWriter, r *http.Request) {
		var q gen.MatchRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		a.mu.Lock()
		cfg := a.running
		a.mu.Unlock()
		live := a.matchLive(cfg)
		// Scheduled rules count as the firewall holds them right now.
		live.Now, live.Scheduled = time.Now().In(scheduleLocation(cfg)), a.ScheduledRules()
		res, err := gen.TestRuleMatchLive(cfg, live, q)
		respond(w, err, res)
	})
	m.HandleFunc("GET /v1/firewall/feeds", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, a.ThreatFeedStatus())
	})
	m.HandleFunc("POST /v1/firewall/feeds/refresh", func(w http.ResponseWriter, r *http.Request) {
		info, err := a.RefreshThreatFeeds()
		respond(w, err, info)
	})
	m.HandleFunc("GET /v1/firewall/countries", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, a.CountryStatus())
	})
	m.HandleFunc("POST /v1/firewall/countries/refresh", func(w http.ResponseWriter, r *http.Request) {
		info, err := a.RefreshCountries()
		respond(w, err, info)
	})
	m.HandleFunc("POST /v1/dns/filter/refresh", func(w http.ResponseWriter, r *http.Request) {
		info, err := a.RefreshBlocklists()
		respond(w, err, info)
	})
	m.HandleFunc("POST /v1/dns/filter/why", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Name string `json:"name"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		res, err := a.DNSFilterWhy(q.Name)
		respond(w, err, res)
	})
	m.HandleFunc("GET /v1/dns/nod", func(w http.ResponseWriter, r *http.Request) {
		res, err := a.DNSNOD()
		respond(w, err, res)
	})
	m.HandleFunc("GET /v1/dns/querylog", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		res, err := a.DNSQueryLog(limit, r.URL.Query().Get("q"))
		respond(w, err, res)
	})
	m.HandleFunc("POST /v1/dns/querylog", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Minutes int  `json:"minutes"`
			FullIP  bool `json:"full_ip"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		res, err := a.StartDNSQueryLog(q.Minutes, q.FullIP, sanitize(r.Header.Get("X-GateNova-User")))
		respond(w, err, res)
	})
	m.HandleFunc("DELETE /v1/dns/querylog", func(w http.ResponseWriter, r *http.Request) {
		err := a.StopDNSQueryLog(sanitize(r.Header.Get("X-GateNova-User")))
		respond(w, err, map[string]bool{"ok": true})
	})
	m.HandleFunc("POST /v1/dns/cache/clear", func(w http.ResponseWriter, r *http.Request) {
		err := a.ClearDNSCache(sanitize(r.Header.Get("X-GateNova-User")))
		respond(w, err, map[string]bool{"ok": true})
	})
	m.HandleFunc("GET /v1/ha/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, a.HAStatus())
	})
	m.HandleFunc("POST /v1/ha/sync", func(w http.ResponseWriter, r *http.Request) {
		st, err := a.PushHASync()
		if errors.Is(err, ErrConfirmPending) {
			writeErr(w, 409, err)
			return
		}
		respond(w, err, st)
	})
	m.HandleFunc("POST /v1/ha/failover", func(w http.ResponseWriter, r *http.Request) {
		st, err := a.FailoverHA(sanitize(r.Header.Get("X-GateNova-User")))
		respond(w, err, st)
	})
	m.HandleFunc("POST /v1/ha/resume", func(w http.ResponseWriter, r *http.Request) {
		st, err := a.ResumeHA(sanitize(r.Header.Get("X-GateNova-User")))
		respond(w, err, st)
	})

	// System
	m.HandleFunc("POST /v1/system/reset-failed", func(w http.ResponseWriter, r *http.Request) {
		respond(w, a.ResetFailed(r.Header.Get("X-GateNova-User")), map[string]bool{"ok": true})
	})
	m.HandleFunc("POST /v1/system/reboot", func(w http.ResponseWriter, r *http.Request) {
		if who := r.Header.Get("X-GateNova-User"); who != "" {
			a.events.Add(LevelWarn, "Reboot requested by %s", who)
		} else {
			a.events.Add(LevelWarn, "Reboot requested")
		}
		a.SaveState()
		writeJSON(w, 200, map[string]bool{"ok": true})
		go func() { time.Sleep(time.Second); _, _ = a.sys.Run("systemctl", "reboot") }()
	})
	m.HandleFunc("GET /v1/system/update", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, a.UpdateInfo()) })
	m.HandleFunc("POST /v1/system/update", func(w http.ResponseWriter, r *http.Request) {
		out, err := a.InstallUpdate()
		respond(w, err, map[string]string{"output": out})
	})
	// An update file uploaded from the browser: the body is the file itself.
	m.HandleFunc("POST /v1/system/update/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > MaxUpdateFile {
			writeErr(w, 413, errors.New("this file is too large to be a GateNova update"))
			return
		}
		st, err := a.StageUpdate(http.MaxBytesReader(w, r.Body, MaxUpdateFile), r.ContentLength)
		switch {
		case errors.Is(err, ErrNotNewer):
			writeErr(w, 409, err)
		case err != nil:
			writeErr(w, 422, err)
		default:
			writeJSON(w, 200, st)
		}
	})
	m.HandleFunc("POST /v1/system/update/staged", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Version string `json:"version"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		out, err := a.InstallStagedUpdate(q.Version)
		respond(w, err, map[string]string{"output": out})
	})
	m.HandleFunc("DELETE /v1/system/update/staged", func(w http.ResponseWriter, r *http.Request) {
		respond(w, a.DiscardStagedUpdate(), map[string]bool{"ok": true})
	})
	m.HandleFunc("POST /v1/system/backup/export", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Passphrase string `json:"passphrase"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q); err != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		a.mu.Lock()
		cfg := a.running.Clone()
		a.mu.Unlock()
		var data []byte
		var err error
		encrypted := q.Passphrase != ""
		if encrypted {
			data, err = config.EncryptBackup(cfg, q.Passphrase)
		} else {
			data, err = json.MarshalIndent(cfg, "", "  ")
			if err == nil {
				data = append(data, '\n')
			}
		}
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		ext := "json"
		if encrypted {
			ext = "gnbackup"
		}
		name := fmt.Sprintf("gatenova-%s-%s.%s", cfg.System.Hostname, time.Now().Format("2006-01-02"), ext)
		writeJSON(w, 200, map[string]any{"filename": name, "encrypted": encrypted, "data": string(data)})
	})
	m.HandleFunc("POST /v1/system/backup/preview", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Data       string `json:"data"`
			Passphrase string `json:"passphrase"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&q); err != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		cfg, encrypted, err := config.DecodeBackup([]byte(q.Data), q.Passphrase)
		if errors.Is(err, config.ErrBackupEncrypted) {
			writeJSON(w, 200, map[string]any{"encrypted": true, "need_passphrase": true})
			return
		}
		if err != nil {
			var ve *config.ValidationError
			if errors.As(err, &ve) {
				writeJSON(w, 422, ve)
				return
			}
			writeErr(w, 400, err)
			return
		}
		a.mu.Lock()
		running := a.running.Clone()
		a.mu.Unlock()
		changes := config.Diff(running, cfg)
		writeJSON(w, 200, map[string]any{
			"encrypted":     encrypted,
			"valid":         true,
			"hostname":      cfg.System.Hostname,
			"wans":          len(cfg.WANs),
			"lans":          len(cfg.LANs),
			"changes":       nonNil(changes),
			"needs_confirm": config.NeedsConfirm(changes),
		})
	})
	m.HandleFunc("POST /v1/system/backup/restore", func(w http.ResponseWriter, r *http.Request) {
		if stale(w, r) {
			return
		}
		var q struct {
			Data       string `json:"data"`
			Passphrase string `json:"passphrase"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&q); err != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		cfg, _, err := config.DecodeBackup([]byte(q.Data), q.Passphrase)
		if err != nil {
			var ve *config.ValidationError
			if errors.As(err, &ve) {
				writeJSON(w, 422, ve)
				return
			}
			writeErr(w, 400, err)
			return
		}
		save(w, r, cfg)
	})

	// Hooks from pppd and dnsmasq (root-only callers via the same socket).
	m.HandleFunc("POST /v1/hook/ppp-up", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			WAN string   `json:"wan"`
			DNS []string `json:"dns"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		var dns []string
		for _, d := range q.DNS {
			if net.ParseIP(d) != nil {
				dns = append(dns, d)
			}
		}
		a.health.PPPUp(q.WAN, dns)
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	m.HandleFunc("POST /v1/hook/dhcp", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Action, MAC, IP, Host string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		// Rebuild /run/gatenova/hosts on lease add/old/del so DNSNova serves
		// fresh local names within a few seconds.
		if q.Action == "add" || q.Action == "old" || q.Action == "del" {
			a.kickHostsSync()
		}
		// A new lease may be a new device (or one back after its lease
		// ran out): the new device check decides, by what it has seen.
		if q.Action == "add" && net.ParseIP(q.IP) != nil {
			select {
			case a.newDeviceKick <- struct{}{}:
			default:
			}
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	m.HandleFunc("POST /v1/hook/ha-state", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ State string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
			writeErr(w, 400, errors.New("bad request"))
			return
		}
		a.SetHAState(q.State)
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	return m
}

// Status is the dashboard payload.
type Status struct {
	System   SystemInfo    `json:"system"`
	WANs     []WANStatus   `json:"wans"`
	LANs     []LANStatus   `json:"lans"`
	Firewall FirewallInfo  `json:"firewall"`
	QoS      QoSInfo       `json:"qos"`
	IPv6     IPv6Info      `json:"ipv6"`
	DNS      DNSInfo       `json:"dns"`
	Devices  DevCount      `json:"devices"`
	Confirm  *ConfirmState `json:"confirm,omitempty"`
	Pending  int           `json:"pending_changes"`
	MultiWAN string        `json:"multiwan_mode"`
	Health   HealthSummary `json:"health"`
	// UpdateAvailable is the newer version the daily check found, if any.
	UpdateAvailable string `json:"update_available,omitempty"`
	// UpdateInstalled is a newer version already written to the spare slot,
	// waiting for a reboot to become active.
	UpdateInstalled string `json:"update_installed,omitempty"`
}

type LANStatus struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	IfName  string   `json:"ifname"`
	Address string   `json:"address"`
	DHCP    bool     `json:"dhcp"`                 // GateNova hands out addresses
	Relay   bool     `json:"dhcp_relay,omitempty"` // or forwards requests to another server
	IPv6    []string `json:"ipv6"`
	RxBps   float64  `json:"rx_bps"`
	TxBps   float64  `json:"tx_bps"`
}

type FirewallInfo struct {
	Rules        int    `json:"rules"`
	PortForwards int    `json:"port_forwards"`
	Blocked      uint64 `json:"blocked"`       // since the rules were last loaded
	BlockedToday uint64 `json:"blocked_today"` // since local midnight
	// BlockedHours: today's drops by local hour, from midnight; the last
	// is the current hour where the firewall is.
	BlockedHours []uint64 `json:"blocked_hours"`
	// ThreatRanges: what the threat feeds hold, when they are on.
	ThreatRanges int  `json:"threat_ranges"`
	Offload      bool `json:"offload"`
}

// demoHours spreads a dry run's count over the hours so far, busier at
// night as scans are.
func demoHours(total uint64, now int) []uint64 {
	out := make([]uint64, 24)
	weight := func(h int) uint64 {
		w := 3 + (h*7+5)%6
		if h < 6 {
			w += 4
		}
		return uint64(w)
	}
	var sum uint64
	for h := 0; h <= now; h++ {
		sum += weight(h)
	}
	var given uint64
	for h := 0; h <= now && sum > 0; h++ {
		out[h] = total * weight(h) / sum
		given += out[h]
	}
	out[now] += total - given
	return out[:now+1]
}

type QoSInfo struct {
	Enabled bool     `json:"enabled"`
	Lines   []string `json:"lines"`
}

type IPv6Info struct {
	Enabled bool     `json:"enabled"`
	WAN     string   `json:"wan"`
	Prefix  []string `json:"prefix"`
}

type DNSInfo struct {
	Upstream string   `json:"upstream"`
	Servers  []string `json:"servers"` // what the router asks now
	// ISP lists the servers the WANs learned (DHCP, PPPoE), whichever
	// upstream is in use, so the settings can show what "From ISP" means.
	ISP       []string       `json:"isp"`
	DNSSEC    bool           `json:"dnssec"`
	Encrypted *EncryptedInfo `json:"encrypted,omitempty"`
	Filter    *DNSFilterInfo `json:"filter,omitempty"`
	Recursive *RecursiveInfo `json:"recursive,omitempty"`
	DoQ       bool           `json:"doq,omitempty"`
	NOD       bool           `json:"nod,omitempty"`
}

type DevCount struct {
	Online int `json:"online"`
	Total  int `json:"total"`
}

func (a *Agent) Status() Status {
	a.mu.Lock()
	cfg := a.running
	var conf *ConfirmState
	if a.pending != nil {
		conf = a.pending.state()
	}
	pending := len(config.Diff(a.running, a.candidate))
	a.mu.Unlock()

	rates := a.stats.Rates()
	st := Status{System: a.stats.System(cfg, a.Version), Confirm: conf, Pending: pending, MultiWAN: string(cfg.MultiWAN.Mode)}
	st.WANs = a.health.Status(rates)
	if st.WANs == nil {
		st.WANs = []WANStatus{}
	}
	for i := range cfg.LANs {
		l := &cfg.LANs[i]
		ls := LANStatus{ID: l.ID, Name: l.Name, IfName: l.IfName(), Address: l.Address, DHCP: l.DHCP.Serves(), Relay: l.DHCP.Relays(), IPv6: ifaceIPv6Global(l.IfName())}
		if r, ok := rates[l.IfName()]; ok {
			ls.RxBps, ls.TxBps = r[0], r[1]
		}
		if a.sys.DryRun() && l.IPv6.Enabled {
			ls.IPv6 = []string{fmt.Sprintf("2001:db8:4a1:%x::1/64", l.IPv6.SubnetID)}
		}
		st.LANs = append(st.LANs, ls)
	}
	enabledRules := 0
	for _, r := range cfg.Firewall.Rules {
		if r.Enabled {
			enabledRules++
		}
	}
	enabledPF := 0
	for _, p := range cfg.PortForwards {
		if p.Enabled {
			enabledPF++
		}
	}
	st.Firewall = FirewallInfo{Rules: enabledRules, PortForwards: enabledPF, Blocked: a.stats.Blocked(a.sys), Offload: cfg.System.FlowOffload}
	st.Firewall.BlockedToday = a.usage.BlockedToday()
	st.Firewall.BlockedHours = a.usage.BlockedHours()
	if cfg.Firewall.ThreatFeeds.Enabled {
		a.threatFeeds.mu.Lock()
		st.Firewall.ThreatRanges = a.threatFeeds.ipv4 + a.threatFeeds.ipv6
		a.threatFeeds.mu.Unlock()
	}
	if a.sys.DryRun() { // no usage loop runs
		st.Firewall.BlockedToday = st.Firewall.Blocked * 3
		st.Firewall.BlockedHours = demoHours(st.Firewall.BlockedToday, time.Now().Hour())
		if t := a.ThreatFeedStatus(); t.Enabled {
			st.Firewall.ThreatRanges = t.IPv4 + t.IPv6
		}
	}
	st.QoS.Lines = []string{}
	for _, w := range cfg.EnabledWANs() {
		if w.QoS.Enabled {
			st.QoS.Enabled = true
			st.QoS.Lines = append(st.QoS.Lines, w.Name+" "+strconv.Itoa(w.QoS.DownloadMbps)+"/"+strconv.Itoa(w.QoS.UploadMbps)+" Mbps")
		}
	}
	st.IPv6.Prefix = []string{}
	if w := cfg.IPv6WAN(); w != nil {
		st.IPv6.Enabled, st.IPv6.WAN = true, w.Name
		for _, ls := range st.LANs {
			st.IPv6.Prefix = append(st.IPv6.Prefix, ls.IPv6...)
		}
	}
	st.DNS = DNSInfo{
		Upstream:  cfg.DNS.Upstream,
		Servers:   cfg.DNS.Servers,
		DNSSEC:    cfg.DNS.DNSSEC && cfg.DNS.Recursive != nil && cfg.DNS.Recursive.Enabled,
		Encrypted: a.encryptedInfo(cfg),
		Filter:    a.filterInfo(cfg),
		Recursive: a.recursiveInfo(cfg),
		DoQ:       cfg.DNS.Upstream == config.DNSEncrypted && cfg.DNS.DoQ != nil && cfg.DNS.DoQ.Enabled,
		NOD:       cfg.DNS.NOD != nil && cfg.DNS.NOD.Enabled,
	}
	st.DNS.ISP = a.upstreamDNS()
	switch cfg.DNS.Upstream {
	case config.DNSAuto:
		st.DNS.Servers = st.DNS.ISP
	case config.DNSEncrypted:
		st.DNS.Servers = []string{}
		srvs := cfg.DNS.EncryptedServers()
		if doq := cfg.DNS.DoQServers(); len(doq) > 0 {
			srvs = doq
		}
		for _, s := range srvs {
			st.DNS.Servers = append(st.DNS.Servers, cmp.Or(s.Addr, s.Host))
		}
	}
	devs := Devices(a.sys, cfg)
	st.Devices.Total = len(devs)
	for _, d := range devs {
		if d.Online {
			st.Devices.Online++
		}
	}
	st.Health = a.healthSummary(cfg, st.WANs, st.System)
	st.UpdateInstalled = a.installedUpdate()
	if v := a.availableUpdate(); v != "" && versionNewer(v, a.Version) && (st.UpdateInstalled == "" || versionNewer(v, st.UpdateInstalled)) {
		st.UpdateAvailable = v
	}
	return st
}

// upstreamDNS lists the servers systemd-resolved learned from the WANs.
func (a *Agent) upstreamDNS() []string {
	if a.sys.DryRun() {
		return []string{"203.0.113.53", "203.0.113.54"}
	}
	out, err := a.sys.Run("resolvectl", "dns")
	if err != nil {
		return []string{}
	}
	seen := map[string]bool{}
	res := []string{}
	for _, line := range strings.Split(out, "\n") {
		_, list, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		for _, f := range strings.Fields(list) {
			if net.ParseIP(f) != nil && !seen[f] {
				seen[f] = true
				res = append(res, f)
			}
		}
	}
	return res
}

func demoNICs() []NIC {
	return []NIC{
		{Name: "enp1s0", MAC: "00:e0:4c:68:01:a1", Driver: "igc", Carrier: true, SpeedMb: 2500},
		{Name: "enp2s0", MAC: "00:e0:4c:68:01:a2", Driver: "igc", Carrier: true, SpeedMb: 2500},
		{Name: "enp3s0", MAC: "00:e0:4c:68:01:a3", Driver: "igc", Carrier: true, SpeedMb: 1000},
		{Name: "enp4s0", MAC: "00:e0:4c:68:01:a4", Driver: "igc", Carrier: false},
	}
}

func sanitize(s string) string {
	b := []rune{}
	for _, r := range s {
		if r >= 0x20 && r != 0x7f && len(b) < 64 {
			b = append(b, r)
		}
	}
	return string(b)
}

func respond(w http.ResponseWriter, err error, ok any) {
	if err != nil {
		var ve *config.ValidationError
		if errors.As(err, &ve) {
			writeErr(w, 422, err)
			return
		}
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, ok)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Debug("write", "err", err)
	}
}

// writeErr returns {"error": "...", "fields": [...]} so the UI can mark
// fields for validation errors.
func writeErr(w http.ResponseWriter, code int, err error) {
	body := map[string]any{"error": err.Error()}
	var ve *config.ValidationError
	if errors.As(err, &ve) {
		body["error"] = "Some settings need attention."
		body["fields"] = ve.Errors
	}
	writeJSON(w, code, body)
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func dirOf(p string) string {
	if i := strings.LastIndex(p, "/"); i > 0 {
		return p[:i]
	}
	return "."
}

var errDraftChanged = errors.New("The draft changed. Review the latest changes.")

// Omission is the 1.4.0 protocol. An empty or repeated header is not omission.
func (a *Agent) matchesLocked(r *http.Request, change bool) bool {
	ids := r.Header.Values("X-GateNova-Version")
	if len(ids) == 0 {
		return true
	}
	if len(ids) != 1 || ids[0] == "" {
		return false
	}
	if change {
		return a.pending != nil && a.pending.id == ids[0]
	}
	return a.draftID == ids[0]
}

// Check, mutate and capture the reply under one lock. A later writer must
// never lend its version to the response for an earlier save.
func (a *Agent) editResponse(w http.ResponseWriter, r *http.Request, change bool, edit func() error) {
	a.mu.Lock()
	if !a.matchesLocked(r, change) {
		err := errDraftChanged
		if change {
			err = errors.New("This change is no longer pending.")
			if a.expiryErr != nil && r.Header.Get("X-GateNova-Version") == a.expiredID {
				err = a.expiryErr
			}
		}
		a.mu.Unlock()
		writeErr(w, 409, err)
		return
	}
	err := edit()
	state := a.stateLocked()
	a.mu.Unlock()
	if err != nil && (r.URL.Path == "/v1/candidate" || r.URL.Path == "/v1/system/backup/restore") {
		writeErr(w, 422, err)
		return
	}
	respond(w, err, state)
}
