package config

import "testing"

func extrasConfig(t *testing.T) *Config {
	t.Helper()
	c := wgConfig(t) // LAN 192.168.1.0/24, guest VLAN 10.30.0.0/24, tunnel 10.66.0.0/24
	c.Routes = []Route{{ID: "lab", Enabled: true, Destination: "10.50.0.0/16", Gateway: "192.168.1.2", Description: "Lab"}}
	c.DDNS = []DDNS{
		{ID: "cf", Enabled: true, Provider: DDNSCloudflare, Hostname: "home.example.com", WAN: "wan1", Token: "tok"},
		{ID: "duck", Enabled: true, Provider: DDNSDuckDNS, Hostname: "myhome.duckdns.org", WAN: "wan1", Token: "tok"},
		{ID: "noip", Enabled: true, Provider: DDNSNoIP, Hostname: "me.ddns.net", WAN: "wan1", Username: "u", Token: "p"},
		{ID: "own", Enabled: true, Provider: DDNSCustom, Hostname: "x.example.net", WAN: "wan1", URL: "https://dyn.example.net/update?h={hostname}&ip={ip}"},
	}
	c.UPnP = UPnP{Enabled: true, WAN: "wan1", LANs: []string{"lan"}}
	c.Normalize()
	return c
}

func TestExtrasAreValid(t *testing.T) {
	if errs := fieldErrors(t, extrasConfig(t)); len(errs) != 0 {
		t.Fatalf("valid routes, DDNS and UPnP rejected: %v", errs)
	}
}

func TestExtrasValidation(t *testing.T) {
	cases := []struct {
		name string
		edit func(c *Config)
		path string
	}{
		{"route not a network", func(c *Config) { c.Routes[0].Destination = "10.50.0.1/16" }, "routes[0].destination"},
		{"default route", func(c *Config) { c.Routes[0].Destination = "0.0.0.0/0" }, "routes[0].destination"},
		{"route overlaps a LAN", func(c *Config) { c.Routes[0].Destination = "192.168.0.0/16" }, "routes[0].destination"},
		{"gateway not on a local network", func(c *Config) { c.Routes[0].Gateway = "172.20.0.1" }, "routes[0].gateway"},
		{"gateway is the router", func(c *Config) { c.Routes[0].Gateway = "192.168.1.1" }, "routes[0].gateway"},
		{"duplicate destination", func(c *Config) { r := c.Routes[0]; r.ID = "lab2"; c.Routes = append(c.Routes, r) }, "routes[1].destination"},
		{"duplicate route id", func(c *Config) {
			c.Routes = append(c.Routes, Route{ID: "lab", Enabled: true, Destination: "10.60.0.0/16", Gateway: "192.168.1.3"})
		}, "routes[1].id"},
		{"unknown provider", func(c *Config) { c.DDNS[0].Provider = "dyn" }, "ddns[0].provider"},
		{"bad hostname", func(c *Config) { c.DDNS[0].Hostname = "home" }, "ddns[0].hostname"},
		{"duckdns name elsewhere", func(c *Config) { c.DDNS[1].Hostname = "myhome.example.com" }, "ddns[1].hostname"},
		{"missing token", func(c *Config) { c.DDNS[0].Token = "" }, "ddns[0].token"},
		{"no-ip without username", func(c *Config) { c.DDNS[2].Username = "" }, "ddns[2].username"},
		{"custom URL without {ip}", func(c *Config) { c.DDNS[3].URL = "https://dyn.example.net/update" }, "ddns[3].url"},
		{"custom URL over http", func(c *Config) { c.DDNS[3].URL = "http://dyn.example.net/u?ip={ip}" }, "ddns[3].url"},
		{"unknown WAN", func(c *Config) { c.DDNS[0].WAN = "wan9" }, "ddns[0].wan"},
		{"UPnP on a guest network", func(c *Config) { c.UPnP.LANs = []string{"lan", "guest"} }, "upnp.lans[1]"},
		{"UPnP without networks", func(c *Config) { c.UPnP.LANs = nil }, "upnp.lans"},
		{"UPnP on an unknown WAN", func(c *Config) { c.UPnP.WAN = "wan7" }, "upnp.wan"},
	}
	for _, tc := range cases {
		c := extrasConfig(t)
		tc.edit(c)
		if _, ok := fieldErrors(t, c)[tc.path]; !ok {
			t.Errorf("%s: no error at %s (got %v)", tc.name, tc.path, fieldErrors(t, c))
		}
	}
}

func TestExtrasDefaults(t *testing.T) {
	c := Default([]string{"eth0", "eth1"})
	if c.Routes == nil || c.DDNS == nil || c.UPnP.Enabled || c.UPnP.LANs == nil {
		t.Errorf("defaults: routes %v ddns %v upnp %+v", c.Routes, c.DDNS, c.UPnP)
	}
}
