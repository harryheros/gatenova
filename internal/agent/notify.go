package agent

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
)

type message struct {
	Kind  string    `json:"kind"`
	Title string    `json:"title"`
	Body  string    `json:"body"`
	Time  time.Time `json:"time"`
}

type queued struct {
	m       message
	pending map[string]bool // channels still to reach: "email" or a webhook id
}

type outage struct {
	since    time.Time
	reported bool
}

// notifier turns events into messages and keeps each one until every
// channel has taken it, so an outage report still arrives when the only
// line comes back. Messages older than a day are dropped.
type notifier struct {
	mu      sync.Mutex
	flushMu sync.Mutex
	queue   []*queued
	down    map[string]*outage
	logins  map[string][]time.Time
	alerted map[string]time.Time
	deliver func(n config.Notify, host, channel string, m message) error
}

func newNotifier() *notifier {
	return &notifier{down: map[string]*outage{}, logins: map[string][]time.Time{}, alerted: map[string]time.Time{}, deliver: deliver}
}

func channels(n config.Notify) []string {
	var out []string
	if n.Email.Enabled {
		out = append(out, "email")
	}
	for _, w := range n.Webhooks {
		if w.Enabled {
			out = append(out, w.ID)
		}
	}
	return out
}

func (n *notifier) enqueue(c *config.Config, m message) {
	ch := channels(c.Notify)
	if len(ch) == 0 {
		return
	}
	q := &queued{m: m, pending: map[string]bool{}}
	for _, id := range ch {
		q.pending[id] = true
	}
	n.queue = append(n.queue, q)
}

func clockIn(c *config.Config, t time.Time) string {
	if loc, err := time.LoadLocation(c.System.Timezone); err == nil {
		t = t.In(loc)
	}
	return t.Format("15:04")
}

func minutes(d time.Duration) string {
	m := int(d.Round(time.Minute) / time.Minute)
	if m == 1 {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", m)
}

// observe follows the WAN states. Outages shorter than the configured
// minimum (reboots, redials, a cable moved) are never reported.
func (n *notifier) observe(c *config.Config, wans []WANStatus, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	min := time.Duration(c.Notify.MinOutageMinutes) * time.Minute
	var upNames []string
	for _, w := range wans {
		if w.State == "up" {
			upNames = append(upNames, w.Name)
		}
	}
	for _, w := range wans {
		o := n.down[w.ID]
		if w.Disconnected {
			delete(n.down, w.ID) // down by hand: no outage
			continue
		}
		switch w.State {
		case "down", "connecting":
			if o == nil {
				o = &outage{since: now}
				n.down[w.ID] = o
			}
			if !o.reported && now.Sub(o.since) >= min && c.Notify.Events.WANDown {
				o.reported = true
				rest := "No other line is up, so the internet is unreachable."
				if len(upNames) > 0 {
					rest = "Traffic now uses " + strings.Join(upNames, ", ") + "."
				}
				n.enqueue(c, message{Kind: "wan_down", Title: w.Name + " is down", Time: now,
					Body: fmt.Sprintf("%s has been down since %s. %s", w.Name, clockIn(c, o.since), rest)})
			}
		case "up":
			if o != nil && o.reported {
				n.enqueue(c, message{Kind: "wan_up", Title: w.Name + " is back", Time: now,
					Body: fmt.Sprintf("%s was down from %s to %s (%s).", w.Name, clockIn(c, o.since), clockIn(c, now), minutes(now.Sub(o.since)))})
			}
			delete(n.down, w.ID)
		default: // disabled
			delete(n.down, w.ID)
		}
	}
}

// loginFailed alerts after 5 failed sign-ins from one address within 10
// minutes, at most every 30 minutes per address.
func (n *notifier) loginFailed(c *config.Config, ip string, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var recent []time.Time
	for _, t := range append(n.logins[ip], now) {
		if now.Sub(t) < 10*time.Minute {
			recent = append(recent, t)
		}
	}
	n.logins[ip] = recent
	if len(recent) >= 5 && now.Sub(n.alerted[ip]) > 30*time.Minute && c.Notify.Events.LoginFailures {
		n.alerted[ip] = now
		n.enqueue(c, message{Kind: "login_failures", Title: "Failed sign-ins", Time: now,
			Body: fmt.Sprintf("%d failed sign-ins from %s in the last 10 minutes. Sign-in from there is paused for a while.", len(recent), ip)})
	}
}

// event queues a one-off message when its kind is switched on.
func (n *notifier) event(c *config.Config, kind, title, body string, now time.Time) {
	on := map[string]bool{"new_device": c.Notify.Events.NewDevice, "config_change": c.Notify.Events.ConfigChange}[kind]
	if !on {
		return
	}
	n.mu.Lock()
	n.enqueue(c, message{Kind: kind, Title: title, Body: body, Time: now})
	n.mu.Unlock()
}

// flush tries every pending delivery once.
func (n *notifier) flush(c *config.Config, now time.Time) {
	n.flushMu.Lock()
	defer n.flushMu.Unlock()

	type item struct {
		q   *queued
		chs []string
	}
	n.mu.Lock()
	work := make([]item, 0, len(n.queue))
	for _, q := range n.queue {
		chs := make([]string, 0, len(q.pending))
		for ch := range q.pending {
			chs = append(chs, ch)
		}
		work = append(work, item{q: q, chs: chs})
	}
	n.mu.Unlock()
	for _, w := range work {
		for _, ch := range w.chs {
			if n.deliver(c.Notify, c.System.Hostname, ch, w.q.m) == nil {
				n.mu.Lock()
				delete(w.q.pending, ch)
				n.mu.Unlock()
			}
		}
	}
	n.mu.Lock()
	keep := n.queue[:0]
	live := map[string]bool{}
	for _, ch := range channels(c.Notify) {
		live[ch] = true
	}
	for _, q := range n.queue {
		for ch := range q.pending {
			if !live[ch] {
				delete(q.pending, ch) // channel removed meanwhile
			}
		}
		if len(q.pending) > 0 && now.Sub(q.m.Time) < 24*time.Hour {
			keep = append(keep, q)
		}
	}
	n.queue = keep
	n.mu.Unlock()
}

func deliver(n config.Notify, host, ch string, m message) error {
	if ch == "email" {
		return sendEmail(n.Email, host, m)
	}
	for _, w := range n.Webhooks {
		if w.ID == ch {
			return sendWebhook(w, host, m)
		}
	}
	return nil
}

var hookClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return errors.New("refusing redirect to unsupported scheme")
		}
		if h := req.URL.Hostname(); h == "localhost" {
			return errors.New("refusing redirect to localhost")
		} else if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()) {
			return errors.New("refusing redirect to local address")
		}
		return nil
	},
}

func sendWebhook(w config.Webhook, host string, m message) error {
	var body []byte
	ctype := "application/json"
	switch w.Format {
	case "discord":
		body, _ = json.Marshal(map[string]string{"content": "**" + m.Title + "**\n" + m.Body})
	case "slack":
		body, _ = json.Marshal(map[string]string{"text": "*" + m.Title + "*\n" + m.Body})
	case "ntfy":
		body, ctype = []byte(m.Body), "text/plain; charset=utf-8"
	default:
		body, _ = json.Marshal(map[string]string{"event": m.Kind, "title": m.Title, "message": m.Body,
			"time": m.Time.UTC().Format(time.RFC3339), "router": host})
	}
	req, err := http.NewRequest(http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", userAgent())
	if w.Format == "ntfy" {
		req.Header.Set("Title", "["+host+"] "+m.Title)
	}
	res, err := hookClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("webhook returned HTTP %d", res.StatusCode)
	}
	return nil
}

func sendEmail(e config.NotifyEmail, host string, m message) error {
	addr := net.JoinHostPort(e.Server, strconv.Itoa(e.Port))
	tlsCfg := &tls.Config{ServerName: e.Server, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	var derr error
	d := &net.Dialer{Timeout: 15 * time.Second}
	if e.Security == "tls" {
		conn, derr = tls.DialWithDialer(d, "tcp", addr, tlsCfg)
	} else {
		conn, derr = d.Dial("tcp", addr)
	}
	if derr != nil {
		return derr
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	c, err := smtp.NewClient(conn, e.Server)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if err := c.Hello("gatenova"); err != nil {
		return err
	}
	if e.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("the mail server does not offer STARTTLS")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return err
		}
	}
	if e.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", e.Username, e.Password, e.Server)); err != nil {
			return err
		}
	}
	if err := c.Mail(e.From); err != nil {
		return err
	}
	for _, to := range e.To {
		if err := c.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	clean := func(s string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(s) }
	body := strings.ReplaceAll(strings.ReplaceAll(m.Body, "\r\n", "\n"), "\n", "\r\n")
	fmt.Fprintf(w, "From: GateNova <%s>\r\nTo: %s\r\nSubject: [%s] %s\r\nDate: %s\r\nMessage-ID: <%s@gatenova>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n%s\r\n",
		e.From, strings.Join(e.To, ", "), clean(host), clean(m.Title), m.Time.Format(time.RFC1123Z), hex.EncodeToString(id),
		body)
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func atoiOr(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}

// notifyLoop follows the lines and retries deliveries every 30 seconds.
func (a *Agent) notifyLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		a.mu.Lock()
		cfg := a.running
		a.mu.Unlock()
		now := time.Now()
		a.notify.observe(cfg, a.health.Status(nil), now)
		a.notify.flush(cfg, now)
	}
}

func (a *Agent) flushNotify() {
	a.mu.Lock()
	cfg := a.running
	a.mu.Unlock()
	a.notify.flush(cfg, time.Now())
}

// notifyChanges reports applied changes; a.mu is held.
func (a *Agent) notifyChanges(changes []config.Change, user string) {
	var lines []string
	for _, c := range changes {
		lines = append(lines, "- "+c.Text)
	}
	title := "Settings changed"
	if user != "" {
		title += " by " + user
	}
	a.notify.event(a.running, "config_change", title, strings.Join(lines, "\n"), time.Now())
	go a.flushNotify()
}

// TestResult is the outcome of a test message on one channel.
type TestResult struct {
	Channel string `json:"channel"`
	OK      bool   `json:"ok"`
	Error   string `json:"error"`
}

// TestNotify sends a test message through every enabled channel of n,
// which may be unsaved settings from the page.
func (a *Agent) TestNotify(n config.Notify) []TestResult {
	a.mu.Lock()
	host := a.running.System.Hostname
	a.mu.Unlock()
	m := message{Kind: "test", Title: "Test message", Body: "Notifications from GateNova work.", Time: time.Now()}
	out := []TestResult{}
	for _, ch := range channels(n) {
		name := "Email"
		for _, w := range n.Webhooks {
			if w.ID == ch {
				name = w.Name
			}
		}
		err := a.notify.deliver(n, host, ch, m)
		r := TestResult{Channel: name, OK: err == nil}
		if err != nil {
			r.Error = err.Error()
		}
		out = append(out, r)
	}
	return out
}
