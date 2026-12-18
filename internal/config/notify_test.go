package config

import "testing"

func TestNotifyDefaultsAreQuiet(t *testing.T) {
	c := Default([]string{"eth0", "eth1"})
	n := c.Notify
	if n.Email.Enabled || len(n.Webhooks) != 0 || n.Webhooks == nil || n.Email.To == nil {
		t.Errorf("channels must start empty: %+v", n)
	}
	if !n.Events.WANDown || !n.Events.LoginFailures || n.Events.NewDevice || n.Events.ConfigChange || n.MinOutageMinutes != 5 {
		t.Errorf("default events: %+v", n)
	}
	if errs := fieldErrors(t, c); len(errs) != 0 {
		t.Fatal(errs)
	}
}

func TestNotifyValidation(t *testing.T) {
	good := func() *Config {
		c := Default([]string{"eth0", "eth1"})
		c.Notify.Email = NotifyEmail{Enabled: true, Server: "smtp.example.com", Port: 587, Security: "starttls", Username: "u", Password: "p",
			From: "router@example.com", To: []string{"me@example.com"}}
		c.Notify.Webhooks = []Webhook{{ID: "w1", Name: "Phone", Enabled: true, Format: "ntfy", URL: "https://ntfy.sh/my-router"},
			{ID: "w2", Name: "Home Assistant", Enabled: true, Format: "json", URL: "http://192.168.1.20:8123/api/webhook/x"}}
		c.Syslog = Syslog{Enabled: true, Server: "192.168.1.30", Port: 514, Protocol: "udp"}
		c.Normalize()
		return c
	}
	if errs := fieldErrors(t, good()); len(errs) != 0 {
		t.Fatalf("valid settings rejected: %v", errs)
	}
	cases := []struct {
		name string
		edit func(c *Config)
		path string
	}{
		{"no server", func(c *Config) { c.Notify.Email.Server = "" }, "notify.email.server"},
		{"bad port", func(c *Config) { c.Notify.Email.Port = 0 }, "notify.email.port"},
		{"bad security", func(c *Config) { c.Notify.Email.Security = "ssl3" }, "notify.email.security"},
		{"bad from", func(c *Config) { c.Notify.Email.From = "router" }, "notify.email.from"},
		{"no recipients", func(c *Config) { c.Notify.Email.To = nil }, "notify.email.to"},
		{"bad recipient", func(c *Config) { c.Notify.Email.To = []string{"x@"} }, "notify.email.to[0]"},
		{"header injection", func(c *Config) { c.Notify.Email.From = "a@b.c\r\nBcc: x@y.z" }, "notify.email.from"},
		{"webhook format", func(c *Config) { c.Notify.Webhooks[0].Format = "teams2" }, "notify.webhooks[0].format"},
		{"webhook url", func(c *Config) { c.Notify.Webhooks[0].URL = "ftp://x" }, "notify.webhooks[0].url"},
		{"webhook id", func(c *Config) { c.Notify.Webhooks[1].ID = "w1" }, "notify.webhooks[1].id"},
		{"outage minutes", func(c *Config) { c.Notify.MinOutageMinutes = 0 }, "notify.min_outage_minutes"},
		{"syslog server", func(c *Config) { c.Syslog.Server = "not a host" }, "syslog.server"},
		{"syslog protocol", func(c *Config) { c.Syslog.Protocol = "sctp" }, "syslog.protocol"},
		{"syslog port", func(c *Config) { c.Syslog.Port = 70000 }, "syslog.port"},
	}
	for _, tc := range cases {
		c := good()
		tc.edit(c)
		if _, ok := fieldErrors(t, c)[tc.path]; !ok {
			t.Errorf("%s: no error at %s (got %v)", tc.name, tc.path, fieldErrors(t, c))
		}
	}
}
