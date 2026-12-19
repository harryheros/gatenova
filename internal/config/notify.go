package config

import (
	"fmt"
	"net/mail"
	"net/url"
	"strings"
)

// Notify sends selected events by email or webhook. Nothing is sent until
// a channel is set up.
type Notify struct {
	Email    NotifyEmail  `json:"email"`
	Webhooks []Webhook    `json:"webhooks"`
	Events   NotifyEvents `json:"events"`
	// MinOutageMinutes: shorter outages (reboots, redials, a cable moved)
	// are not reported.
	MinOutageMinutes int `json:"min_outage_minutes"`
}

type NotifyEmail struct {
	Enabled  bool     `json:"enabled"`
	Server   string   `json:"server"`
	Port     int      `json:"port"`
	Security string   `json:"security"` // starttls | tls | none
	Username string   `json:"username"`
	Password string   `json:"password"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

type Webhook struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Format  string `json:"format"` // json | discord | slack | ntfy
	URL     string `json:"url"`
}

type NotifyEvents struct {
	WANDown       bool `json:"wan_down"`
	LoginFailures bool `json:"login_failures"`
	NewDevice     bool `json:"new_device"`
	ConfigChange  bool `json:"config_change"`
}

// Syslog copies the router's log to a log server.
type Syslog struct {
	Enabled  bool   `json:"enabled"`
	Server   string `json:"server"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // udp | tcp
}

func (c *Config) normalizeNotify(fresh bool) {
	n := &c.Notify
	if n.Webhooks == nil {
		n.Webhooks = []Webhook{}
	}
	if n.Email.To == nil {
		n.Email.To = []string{}
	}
	if n.Email.Port == 0 {
		n.Email.Port = 587
	}
	if n.Email.Security == "" {
		n.Email.Security = "starttls"
	}
	if fresh {
		n.Events = NotifyEvents{WANDown: true, LoginFailures: true}
		n.MinOutageMinutes = 5
	}
	if c.Syslog.Port == 0 {
		c.Syslog.Port = 514
	}
	if c.Syslog.Protocol == "" {
		c.Syslog.Protocol = "udp"
	}
}

func validAddress(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && strings.Contains(s, ".") && !strings.ContainsAny(s, "\r\n<>")
}

func (c *Config) validateNotify(v *validator) {
	n := &c.Notify
	if e := &n.Email; e.Enabled {
		if !validHost(e.Server) {
			v.add("notify.email.server", "Enter the mail server's name, e.g. smtp.example.com")
		}
		if e.Port < 1 || e.Port > 65535 {
			v.add("notify.email.port", "Port must be between 1 and 65535")
		}
		switch e.Security {
		case "starttls", "tls", "none":
		default:
			v.add("notify.email.security", "Choose STARTTLS, TLS or none")
		}
		if !validAddress(e.From) {
			v.add("notify.email.from", "Enter a plain address such as gatenova@example.com")
		}
		if len(e.To) == 0 {
			v.add("notify.email.to", "Add at least one recipient")
		}
		for i, to := range e.To {
			if !validAddress(to) {
				v.add(fmt.Sprintf("notify.email.to[%d]", i), "Invalid address")
			}
		}
		if strings.ContainsAny(e.Username+e.Password, "\r\n") {
			v.add("notify.email.username", "Invalid characters")
		}
	}
	ids := map[string]bool{}
	for i, w := range n.Webhooks {
		p := fmt.Sprintf("notify.webhooks[%d]", i)
		if !reObjID.MatchString(w.ID) || ids[w.ID] {
			v.add(p+".id", "Missing or duplicate ID")
		}
		ids[w.ID] = true
		switch w.Format {
		case "json", "discord", "slack", "ntfy":
		default:
			v.add(p+".format", "Choose a format")
		}
		u, err := url.Parse(w.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || strings.ContainsAny(w.URL, " \r\n") {
			v.add(p+".url", "Enter an http:// or https:// address")
		}
	}
	if n.MinOutageMinutes < 1 || n.MinOutageMinutes > 1440 {
		v.add("notify.min_outage_minutes", "Enter between 1 and 1440 minutes")
	}
	if s := &c.Syslog; s.Enabled {
		if !validHost(s.Server) {
			v.add("syslog.server", "Enter the log server's address or name")
		}
		if s.Port < 1 || s.Port > 65535 {
			v.add("syslog.port", "Port must be between 1 and 65535")
		}
		if s.Protocol != "udp" && s.Protocol != "tcp" {
			v.add("syslog.protocol", "Choose UDP or TCP")
		}
	}
}
