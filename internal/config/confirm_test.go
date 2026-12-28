package config

import "testing"

func TestManagementConfirmation(t *testing.T) {
	base := wgConfig(t)
	remote := base.Clone()
	remote.Management.AllowLANs = append(remote.Management.AllowLANs, WGID)
	check := func(name string, c *Config, want bool, edit func(*Config)) {
		t.Helper()
		next := c.Clone()
		edit(next)
		next.Normalize()
		changes := Diff(c, next)
		if len(changes) == 0 || NeedsConfirm(changes) != want {
			t.Errorf("%s: %v, want confirmation %v", name, changes, want)
		}
	}
	country := func(c *Config) {
		c.Firewall.Countries = Countries{Enabled: true, Mode: CountryBlock, Codes: []string{"DE"}}
	}
	feed := func(c *Config) { c.Firewall.ThreatFeeds = ThreatFeeds{Enabled: true, Malware: true} }
	forward := func(proto, port string, reflection bool) func(*Config) {
		return func(c *Config) {
			c.PortForwards = []PortForward{{ID: "pf", Name: "Service", Enabled: true, WAN: "any", Protocol: proto, ExternalPort: port, Reflection: reflection, InternalIP: "192.168.1.23"}}
		}
	}
	for _, tc := range []struct {
		name string
		cfg  *Config
		wg   bool
	}{{"LAN", base, false}, {"VPN", remote, true}} {
		check(tc.name+" country", tc.cfg, tc.wg, country)
		check(tc.name+" feed", tc.cfg, tc.wg, feed)
		check(tc.name+" UDP range", tc.cfg, tc.wg, forward("tcp/udp", "51819-51821", false))
		check(tc.name+" UDP exact", tc.cfg, tc.wg, forward("udp", "51820", false))
		check(tc.name+" TCP", tc.cfg, false, forward("tcp", "51820", false))
		check(tc.name+" unrelated", tc.cfg, false, forward("udp", "5000", false))
		check(tc.name+" reflected HTTPS", tc.cfg, true, forward("tcp", "443", true))
		check(tc.name+" WAN HTTPS", tc.cfg, false, forward("tcp", "443", false))
	}
	filtered := remote.Clone()
	country(filtered)
	feed(filtered)
	filtered.Firewall.ThreatFeeds.AllowedIPs = []string{"9.9.9.9"}
	check("country outbound", filtered, false, func(c *Config) { c.Firewall.Countries.Outbound = true })
	check("block more", filtered, true, func(c *Config) { c.Firewall.Countries.Codes = append(c.Firewall.Countries.Codes, "US") })
	check("country off", filtered, false, func(c *Config) { c.Firewall.Countries.Enabled = false })
	check("remove exception", filtered, true, func(c *Config) { c.Firewall.ThreatFeeds.AllowedIPs = nil })
	check("feed off", filtered, false, func(c *Config) { c.Firewall.ThreatFeeds.Enabled = false })
	check("feed source added", filtered, true, func(c *Config) { c.Firewall.ThreatFeeds.Scanners = true })
	filtered.Firewall.Countries.Mode = CountryAllow
	check("allow more", filtered, false, func(c *Config) { c.Firewall.Countries.Codes = append(c.Firewall.Countries.Codes, "US") })
	check("allow fewer", filtered, true, func(c *Config) { c.Firewall.Countries.Codes = []string{"FR"} })
	check("management removed", remote, true, func(c *Config) { c.Management.AllowLANs = []string{"lan"} })
	check("management added", base, false, func(c *Config) { c.Management.AllowLANs = append(c.Management.AllowLANs, WGID) })
	check("timer", remote, false, func(c *Config) { c.Management.ConfirmSeconds = 90 })
	check("HTTPS", remote, true, func(c *Config) { c.Management.HTTPSPort = 8443 })
	check("delete peer", remote, true, func(c *Config) { c.WireGuard.Peers = c.WireGuard.Peers[1:] })
	check("peer label", remote, false, func(c *Config) { c.WireGuard.Peers[0].Name = "New label" })
	check("VPN port", remote, true, func(c *Config) { c.WireGuard.ListenPort++ })
	check("LAN label", base, false, func(c *Config) { c.LANs[0].Name = "Office" })
	off := remote.Clone()
	off.WANs[0].Enabled = false
	check("inactive forward", off, false, forward("udp", "51820", false))
	ssh := base.Clone()
	ssh.Management.SSH = SSH{Enabled: true, Port: 22}
	check("SSH disabled", ssh, true, func(c *Config) { c.Management.SSH.Enabled = false })
	check("SSH keys required", ssh, true, func(c *Config) { c.Management.SSH.KeysOnly = true })
	check("reflected SSH", ssh, true, forward("tcp", "22", true))
	check("timezone", base, false, func(c *Config) { c.System.Timezone = "Europe/Paris" })
	check("qos", base, false, func(c *Config) { c.WANs[0].QoS = QoS{Enabled: true, UploadMbps: 100, DownloadMbps: 200} })
	check("multiwan", remote, false, func(c *Config) { c.MultiWAN.Mode = MWBalance })
	check("quarantine", remote, false, func(c *Config) { c.Firewall.Quarantined = []string{"02:00:00:00:00:01"} })
	check("IPTV", base, false, func(c *Config) { c.IPTV = IPTV{Enabled: true, Port: "eth8", WAN: "wan1", VLAN: 800} })
	check("policy route", remote, false, func(c *Config) {
		c.PolicyRoutes = []PolicyRoute{{ID: "new", Enabled: true, WAN: "wan1", Destination: "any", Source: "any", Protocol: "any", Fallback: PolicyFallbackDefault}}
	})
	r := Route{ID: "site", Destination: "10.11.0.0/16", Gateway: "192.168.1.3", Enabled: true}
	routed := base.Clone()
	routed.Routes = []Route{r}
	check("add route", base, true, func(c *Config) { c.Routes = []Route{r} })
	check("remove route", routed, true, func(c *Config) { c.Routes = nil })
	check("route via", routed, true, func(c *Config) { c.Routes[0].Gateway = "192.168.1.4" })
	check("route label", routed, false, func(c *Config) { c.Routes[0].Description = "Office" })
	check("disabled route", base, false, func(c *Config) { c.Routes = []Route{r}; c.Routes[0].Enabled = false })
	pair := base.Clone()
	pair.HA = HA{Enabled: true, Role: HARolePrimary, Priority: 120, SyncInterface: "lan", PeerAddress: "192.168.1.2", SharedSecret: "0123456789abcdef0123456789abcdef", VirtualIPs: []HAVirtualIP{{Interface: "lan", Address: "192.168.1.254/24"}}}
	pair.Normalize()
	check("enable HA", base, true, func(c *Config) { c.HA = pair.HA })
	check("remove HA", pair, true, func(c *Config) { c.HA.Enabled = false })
	check("VIP", pair, true, func(c *Config) { c.HA.VirtualIPs[0].Address = "192.168.1.253/24" })
	check("election", pair, true, func(c *Config) { c.HA.Priority++ })
	check("sync port", pair, false, func(c *Config) { c.HA.SyncPort++ })
}
