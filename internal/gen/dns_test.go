package gen

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gatenova/internal/config"
)

func dnsmasqConf(t *testing.T, c *config.Config) string {
	t.Helper()
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	return out.Components["dnsmasq"][0].Content
}

func dnsnovaConf(t *testing.T, c *config.Config) string {
	t.Helper()
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	return out.Components["dns"][0].Content
}

func TestEncryptedDNSRenders(t *testing.T) {
	c := loadFull(t)
	c.DNS.Upstream = config.DNSEncrypted
	c.DNS.Encrypted = config.EncryptedDNS{Provider: config.EncQuad9, Protocol: "doh", Servers: []string{}}
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	// dnsmasq is pure DHCP (port=0) and must never carry DNS forwarding.
	conf := out.Components["dnsmasq"][0].Content
	if !strings.Contains(conf, "port=0\n") || strings.Contains(conf, "server=") {
		t.Fatalf("dnsmasq must run pure DHCP with port=0:\n%s", conf)
	}
	if _, ok := out.Components["dnsproxy"]; ok {
		t.Fatalf("legacy dnsproxy component must not be emitted")
	}
	files := out.Components["dns"]
	if len(files) != 1 || files[0].Path != DNSNovaPath || files[0].Mode != 0o640 || files[0].Group != "dnsnova" {
		t.Fatalf("unexpected dns files: %+v", files)
	}
	toml := files[0].Content
	for _, want := range []string{
		`mode = "private"`,
		`https://dns.quad9.net/dns-query#9.9.9.9`,
		`https://dns.quad9.net/dns-query#149.112.112.112`,
		`fallback = []`,
		`unix_socket = "/run/dnsnova/control.sock"`,
		`listen = ""`,
		`persist = "off"`,
	} {
		if !strings.Contains(toml, want) {
			t.Errorf("dnsnova.toml missing %q:\n%s", want, toml)
		}
	}
	if strings.Contains(toml, "127.0.0.53:53\"") && strings.Contains(toml, "fallback = [\"udp://127.0.0.53:53\"]") {
		t.Fatalf("fallback must be empty when disabled:\n%s", toml)
	}
}

func TestEncryptedFallbackGoesToTheISPServers(t *testing.T) {
	c := loadFull(t)
	c.DNS.Upstream = config.DNSEncrypted
	c.DNS.Encrypted = config.EncryptedDNS{Provider: config.EncDNSNova, Protocol: "dot", Servers: []string{"dns.example.com"}, Fallback: true}
	toml := dnsnovaConf(t, c)
	for _, want := range []string{
		`primary = ["tls://dns.example.com"]`,
		`fallback = ["udp://127.0.0.53:53"]`,
		`bootstrap = ["127.0.0.53:53"]`,
	} {
		if !strings.Contains(toml, want) {
			t.Fatalf("dnsnova.toml missing %q:\n%s", want, toml)
		}
	}
}

func TestNoForwarderUnlessEncrypted(t *testing.T) {
	for _, up := range []string{config.DNSAuto, config.DNSCustom} {
		c := loadFull(t)
		c.DNS.Upstream = up
		c.DNS.Servers = []string{"9.9.9.9"}
		c.DNS.Encrypted.Provider = config.EncCloudflare
		out, err := Render(c)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := out.Components["dnsproxy"]; ok {
			t.Errorf("%s: legacy dnsproxy configured", up)
		}
		if strings.Contains(out.Components["dnsmasq"][0].Content, "5053") {
			t.Errorf("%s: dnsmasq points at legacy forwarder", up)
		}
		toml := out.Components["dns"][0].Content
		if up == config.DNSAuto && !strings.Contains(toml, `primary = ["udp://127.0.0.53:53"]`) {
			t.Errorf("auto mode must forward to systemd-resolved:\n%s", toml)
		}
		if up == config.DNSCustom && !strings.Contains(toml, `primary = ["udp://9.9.9.9:53"]`) {
			t.Errorf("custom mode must forward to configured server:\n%s", toml)
		}
		if strings.Contains(toml, "cloudflare") || strings.Contains(toml, "tls://") || strings.Contains(toml, "https://") {
			t.Errorf("%s: encrypted upstream leaked into non-encrypted config:\n%s", up, toml)
		}
	}
}

func TestDNSSECSwitch(t *testing.T) {
	c := loadFull(t)
	if conf := dnsmasqConf(t, c); strings.Contains(conf, "dnssec") {
		t.Fatal("pure-DHCP dnsmasq must never carry dnssec")
	}
	if toml := dnsnovaConf(t, c); !strings.Contains(toml, "dnssec = false\n") {
		t.Fatalf("DNSSEC should be off by default:\n%s", toml)
	}
	// Forwarding mode: DNSNova does not validate DNSSEC locally, so dnssec stays
	// false in dnsnova.toml while config.json keeps c.DNS.DNSSEC intact.
	c.DNS.DNSSEC = true
	if conf := dnsmasqConf(t, c); strings.Contains(conf, "dnssec") {
		t.Fatal("pure-DHCP dnsmasq must never carry dnssec even when enabled")
	}
	if toml := dnsnovaConf(t, c); !strings.Contains(toml, "enabled = false\ndnssec = false\n") {
		t.Fatalf("forwarding mode must keep recursion.dnssec = false:\n%s", toml)
	}
	// Recursive mode: local DNSSEC validation follows c.DNS.DNSSEC.
	c.DNS.Recursive = &config.RecursiveDNS{Enabled: true, QNameMinimisation: true, IPv6: true, Fallback: true}
	if toml := dnsnovaConf(t, c); !strings.Contains(toml, "enabled = true\ndnssec = true\n") {
		t.Fatalf("recursive mode with DNSSEC on not rendered in dnsnova.toml:\n%s", toml)
	}
	c.DNS.DNSSEC = false
	if toml := dnsnovaConf(t, c); !strings.Contains(toml, "enabled = true\ndnssec = false\n") {
		t.Fatalf("recursive mode with DNSSEC off not rendered in dnsnova.toml:\n%s", toml)
	}
}

// A LAN hands out the router as DNS server unless it lists its own: IPv4
// ones by DHCP, IPv6 ones in router advertisements, and with only IPv4
// ones listed the advertisements name no DNS server at all, so IPv6
// devices do not go around the LAN's servers to the router.
func TestLANDNSServers(t *testing.T) {
	network := func(t *testing.T, c *config.Config, ifname string) string {
		t.Helper()
		out, err := Render(c)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range out.Components["networkd"] {
			if strings.HasSuffix(f.Path, "30-gn-"+ifname+".network") {
				return f.Content
			}
		}
		t.Fatalf("no network file for %s", ifname)
		return ""
	}
	c := loadFull(t)
	lan := &c.LANs[0]
	ifname := lan.IfName()
	if conf := dnsmasqConf(t, c); !strings.Contains(conf, "dhcp-option=tag:lan,option:dns-server,192.168.1.1\n") {
		t.Error("by default the router should be the DNS server")
	}
	if n := network(t, c, ifname); !strings.Contains(n, "EmitDNS=yes\nDNS=_link_local\n") {
		t.Errorf("by default the router should be advertised over IPv6:\n%s", n)
	}

	lan.DHCP.DNS = []string{"10.0.0.53", "2001:db8::53", "10.0.0.54"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if conf := dnsmasqConf(t, c); !strings.Contains(conf, "dhcp-option=tag:lan,option:dns-server,10.0.0.53,10.0.0.54\n") {
		t.Error("the LAN's IPv4 DNS servers should be handed out")
	}
	if n := network(t, c, ifname); !strings.Contains(n, "EmitDNS=yes\nDNS=2001:db8::53\n") {
		t.Errorf("the LAN's IPv6 DNS server should be advertised:\n%s", n)
	}

	lan.DHCP.DNS = []string{"10.0.0.53"}
	if n := network(t, c, ifname); !strings.Contains(n, "EmitDNS=no\n") || strings.Contains(n, "_link_local") {
		t.Errorf("with only IPv4 servers the router must not be advertised over IPv6:\n%s", n)
	}

	lan.DHCP.DNS = []string{"2001:db8::53"}
	if conf := dnsmasqConf(t, c); !strings.Contains(conf, "dhcp-option=tag:lan,option:dns-server\n") {
		t.Error("with only IPv6 servers DHCP should hand out no IPv4 DNS server, not the router")
	}
}

func TestDNSNovaListenersAccessAndHardening(t *testing.T) {
	c := allFeatures(t)
	// Add a WAN VIP as well to prove WAN VIPs are NEVER added to DNS listeners.
	c.HA.VirtualIPs = append(c.HA.VirtualIPs, config.HAVirtualIP{Interface: c.WANs[0].ID, Address: "203.0.113.254/24"})
	rt := DNSNovaRuntime{
		LinkLocals: map[string][]string{
			c.LANs[0].IfName(): {"fe80::1"},
		},
		LANIPv6Prefixes: []string{"2001:db8:4a1:0::/64"},
		FilterLists:     []string{"/run/gatenova/lists/aaa.txt"},
	}
	files, rev := RenderDNSNova(c, rt)
	if len(files) != 1 || !strings.HasPrefix(rev, "rev-") || !strings.HasSuffix(rev, ".verify.gatenova.invalid") {
		t.Fatalf("unexpected render result: %d files, rev=%q", len(files), rev)
	}
	toml := files[0].Content
	for _, want := range []string{
		`"127.0.0.1:53"`,
		`"192.168.1.1:53"`,
		`"[fe80::1%` + c.LANs[0].IfName() + `]:53"`,
		`"10.66.0.1:53"`,     // WireGuard
		`"192.168.1.254:53"`, // LAN HA VIP
		`"fe80::/10"`,
		`"2001:db8:4a1::/64"`,
		`"192.168.1.0/24"`,
		`"10.66.0.0/24"`,
		`client_qps = 0`,
		`prefix_qps = 0`,
		`global_qps = 0`,
		`rrl_rate = 0`,
		`block_single_label = true`,
		`rebinding_protection = true`,
		`domains = ["` + strings.ToLower(c.System.Domain) + `"]`,
		`allow_private = ["` + strings.ToLower(c.System.Domain) + `"]`,
		`hosts_files = ["/run/gatenova/hosts"]`,
		DNSBootCheckName + " " + DNSBootCheckAddr,
		rev + " " + DNSBootCheckAddr,
	} {
		if !strings.Contains(toml, want) {
			t.Errorf("dnsnova.toml missing %q:\n%s", want, toml)
		}
	}
	for _, forbid := range []string{
		`":53"`,
		`"0.0.0.0:53"`,
		`"[::]:53"`,
		`203.0.113.254`, // WAN VIP must never be in DNS listen
	} {
		if strings.Contains(toml, forbid) {
			t.Errorf("dnsnova.toml must not contain %q:\n%s", forbid, toml)
		}
	}
}

func TestDNSNovaAllowListRoutesAndWireGuardPeers(t *testing.T) {
	c := config.Default([]string{"eth0", "eth1"})
	c.Routes = []config.Route{
		{ID: "r1", Enabled: true, Destination: "10.50.0.0/16", Gateway: "192.168.1.2"},
		{ID: "r2", Enabled: false, Destination: "10.60.0.0/16", Gateway: "192.168.1.2"},
	}
	c.WireGuard = config.WireGuard{
		Enabled: true,
		Address: "10.66.0.1/24",
		Peers: []config.WGPeer{
			{ID: "p1", Enabled: true, Kind: config.PeerSite, Networks: []string{"172.16.10.0/24", "172.16.20.0/24"}},
			{ID: "p2", Enabled: false, Kind: config.PeerSite, Networks: []string{"172.16.30.0/24"}},
			{ID: "p3", Enabled: true, Kind: config.PeerSite, Networks: []string{"0.0.0.0/0"}},
		},
	}
	allow := DNSNovaAllowList(c, DNSNovaRuntime{})
	has := func(want string) bool {
		for _, a := range allow {
			if a == want {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"192.168.1.0/24", "10.50.0.0/16", "10.66.0.0/24", "172.16.10.0/24", "172.16.20.0/24"} {
		if !has(want) {
			t.Errorf("DNSNovaAllowList missing %q: %v", want, allow)
		}
	}
	for _, forbid := range []string{"10.60.0.0/16", "172.16.30.0/24", "0.0.0.0/0"} {
		if has(forbid) {
			t.Errorf("DNSNovaAllowList must not contain %q: %v", forbid, allow)
		}
	}
	c.WireGuard.Enabled = false
	allow = DNSNovaAllowList(c, DNSNovaRuntime{})
	for _, forbid := range []string{"10.66.0.0/24", "172.16.10.0/24", "172.16.20.0/24"} {
		if has(forbid) {
			t.Errorf("DNSNovaAllowList with WireGuard disabled must not contain %q: %v", forbid, allow)
		}
	}
}

func TestDNSNovaGroupsInheritStaticRoutes(t *testing.T) {
	c := loadFull(t)
	c.Routes = []config.Route{
		{ID: "r-guest", Enabled: true, Destination: "10.55.0.0/16", Gateway: "10.30.0.2"},
		{ID: "r-guest-off", Enabled: false, Destination: "10.56.0.0/16", Gateway: "10.30.0.2"},
		{ID: "r-lan", Enabled: true, Destination: "10.50.0.0/16", Gateway: "192.168.1.2"},
	}
	c.DNS.Groups = []config.DNSGroup{
		{LAN: "guest", Filter: "on", IsolateLocal: true},
	}
	toml := dnsnovaConf(t, c)
	if !strings.Contains(toml, `"guest 10.30.0.0/24 10.55.0.0/16 link=vl-guest filter nolocal"`) {
		t.Errorf("guest group should include enabled static route behind guest LAN:\n%s", toml)
	}
	if strings.Contains(toml, "10.56.0.0/16") {
		t.Errorf("disabled static route must not appear in DNSNova config:\n%s", toml)
	}
	// Route behind trusted LAN must be in [access] allow, not in guest group.
	if !strings.Contains(toml, `"10.50.0.0/16"`) {
		t.Errorf("enabled static route behind trusted LAN missing from allow list:\n%s", toml)
	}
}

func TestRenderHostsPrecedenceAndSanitization(t *testing.T) {
	c := config.Default([]string{"eth0", "eth1"})
	c.System.Hostname = "router"
	c.System.Domain = "lan"
	c.DNS.Hosts = []config.HostEntry{
		{Name: "nas", IP: "192.168.1.10"},
		{Name: "app.corp.example", IP: "192.168.1.11"},
	}
	c.LANs[0].DHCP.StaticLeases = []config.StaticLease{
		{MAC: "aa:bb:cc:00:11:22", IP: "192.168.1.20", Name: "printer"},
		{MAC: "aa:bb:cc:00:11:23", IP: "192.168.1.21", Name: "nas"}, // collides with DNS.Hosts -> DNS.Hosts wins
	}

	now := time.Unix(1700000000, 0)
	leaseText := strings.Join([]string{
		"1700003600 11:22:33:44:55:66 192.168.1.101 laptop *",
		"1700003600 11:22:33:44:55:67 192.168.1.102 router *",                     // cannot hijack router name
		"1700003600 11:22:33:44:55:68 192.168.1.103 nas *",                        // cannot hijack custom host
		"1700003600 11:22:33:44:55:69 192.168.1.104 printer *",                    // cannot hijack static lease
		"1699990000 11:22:33:44:55:6a 192.168.1.105 expired-host *",               // expired -> skipped
		"1700003600 11:22:33:44:55:6b 10.99.99.99 outsider *",                     // outside LAN -> skipped
		"1700003600 11:22:33:44:55:6c 192.168.1.106 bad_host#inject *",            // invalid chars -> rejected
		"1700003600 11:22:33:44:55:6d 192.168.1.107 bootcheck.gatenova.invalid *", // .invalid -> rejected
		"0 11:22:33:44:55:6e 192.168.1.108 infinite-lease.lan *",                  // expiry=0 means infinite; domain suffix stripped
	}, "\n")

	leases := ParseDHCPLeases([]byte(leaseText), now)
	hosts := RenderHosts(c, leases)

	for _, want := range []string{
		"192.168.1.1 router.lan router\n",
		"192.168.1.10 nas.lan nas\n",
		"192.168.1.11 app.corp.example\n",
		"192.168.1.20 printer.lan printer\n",
		"192.168.1.101 laptop.lan laptop\n",
		"192.168.1.108 infinite-lease.lan infinite-lease\n",
	} {
		if !strings.Contains(hosts, want) {
			t.Errorf("hosts missing %q:\n%s", want, hosts)
		}
	}
	for _, forbid := range []string{
		"192.168.1.21",
		"192.168.1.102",
		"192.168.1.103",
		"192.168.1.104",
		"expired-host",
		"outsider",
		"bad_host",
		"bootcheck",
	} {
		if strings.Contains(hosts, forbid) {
			t.Errorf("hosts must not contain %q:\n%s", forbid, hosts)
		}
	}
}

// TestDNSNovaTOMLValidatesWithBinary runs `dnsnova -t -c` on rendered configs
// for every GateNova DNS mode when a dnsnova executable is available.
func TestDNSNovaTOMLValidatesWithBinary(t *testing.T) {
	bin, err := exec.LookPath("dnsnova")
	if err != nil {
		if cand := filepath.Join("..", "..", "build", "dnsnova"); func() bool { _, e := os.Stat(cand); return e == nil }() {
			bin = cand
		} else {
			t.Skip("dnsnova binary not installed")
		}
	}
	modes := map[string]func(*config.Config){
		"default-lan": func(c *config.Config) { c.System.Domain = "lan"; c.DNS.Upstream = config.DNSAuto },
		"auto":        func(c *config.Config) { c.DNS.Upstream = config.DNSAuto },
		"custom": func(c *config.Config) {
			c.DNS.Upstream = config.DNSCustom
			c.DNS.Servers = []string{"9.9.9.9", "1.1.1.1"}
		},
		"dot": func(c *config.Config) {
			c.DNS.Upstream = config.DNSEncrypted
			c.DNS.Encrypted = config.EncryptedDNS{Provider: config.EncCloudflare, Protocol: "dot", Fallback: true}
		},
		"doh": func(c *config.Config) {
			c.DNS.Upstream = config.DNSEncrypted
			c.DNS.Encrypted = config.EncryptedDNS{Provider: config.EncQuad9, Protocol: "doh"}
		},
		"filter": func(c *config.Config) {
			c.DNS.Filter = config.DNSFilter{Enabled: true, Malware: true, BlockedDomains: []string{"ads.example"}, AllowedDomains: []string{"ok.example"}}
		},
		"dnssec": func(c *config.Config) { c.DNS.DNSSEC = true },
		"recursive": func(c *config.Config) {
			c.DNS.DNSSEC = true
			c.DNS.Recursive = &config.RecursiveDNS{Enabled: true, QNameMinimisation: true, IPv6: true, Fallback: true}
		},
		"doq": func(c *config.Config) {
			c.DNS.Upstream = config.DNSEncrypted
			c.DNS.Encrypted = config.EncryptedDNS{Provider: config.EncDNSNova, Protocol: "dot", Servers: []string{"dns.example.com"}, Fallback: true}
			c.DNS.DoQ = &config.DoQConfig{Enabled: true, Servers: []string{"quic://dns.example.com:853#203.0.113.10"}}
		},
		"v2-all": func(c *config.Config) {
			c.DNS.DNSSEC = true
			c.DNS.Upstream = config.DNSEncrypted
			c.DNS.Encrypted = config.EncryptedDNS{Provider: config.EncQuad9, Protocol: "doh", Fallback: true}
			c.DNS.Recursive = &config.RecursiveDNS{Enabled: true, QNameMinimisation: true, IPv6: true, Fallback: true}
			c.DNS.DoQ = &config.DoQConfig{Enabled: true, Servers: []string{"quic://dns.example.com"}}
			c.DNS.Forward = []config.DNSForward{
				{Domain: "corp.example.com", Servers: []string{"10.0.0.53", "10.0.0.54:5353"}},
				{Domain: "168.192.in-addr.arpa", Servers: []string{"10.0.0.53"}},
			}
			c.DNS.Groups = []config.DNSGroup{
				{LAN: c.LANs[0].ID, Filter: "on", BlockedDomains: []string{"ads.corp.example"}, AllowedDomains: []string{"ok.corp.example"}},
				{LAN: "guest", Filter: "on", IsolateLocal: true},
			}
			c.DNS.NOD = &config.NODConfig{Enabled: true, Ignore: []string{"example.com", "*.cdn.example.net"}}
		},
	}
	for name, mutate := range modes {
		t.Run(name, func(t *testing.T) {
			c := allFeatures(t)
			mutate(c)
			c.Normalize()
			files, _ := RenderDNSNova(c, DNSNovaRuntime{})
			f := filepath.Join(t.TempDir(), "dnsnova.toml")
			if err := os.WriteFile(f, []byte(files[0].Content), 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(bin, "-t", "-c", f).CombinedOutput(); err != nil {
				t.Fatalf("dnsnova -t rejected %s config: %v\n%s\n--- TOML ---\n%s", name, err, out, files[0].Content)
			}
		})
	}
}
