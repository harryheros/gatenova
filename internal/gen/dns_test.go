package gen

import (
	"encoding/json"
	"strings"
	"testing"

	"gatenova/internal/config"
	"gatenova/internal/dnsproxy"
)

func dnsmasqConf(t *testing.T, c *config.Config) string {
	t.Helper()
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	return out.Components["dnsmasq"][0].Content
}

func TestEncryptedDNSRenders(t *testing.T) {
	c := loadFull(t)
	c.DNS.Upstream = config.DNSEncrypted
	c.DNS.Encrypted = config.EncryptedDNS{Provider: config.EncQuad9, Protocol: "doh", Servers: []string{}}
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	conf := out.Components["dnsmasq"][0].Content
	if !strings.Contains(conf, "server=127.0.0.1#5053\n") || strings.Contains(conf, "server=127.0.0.53") {
		t.Fatalf("dnsmasq must forward only to the encrypted forwarder:\n%s", conf)
	}
	files := out.Components["dnsproxy"]
	if len(files) != 1 || files[0].Path != DNSProxyPath || files[0].Mode != 0o600 {
		t.Fatalf("%+v", files)
	}
	var pc dnsproxy.Config
	if err := json.Unmarshal([]byte(files[0].Content), &pc); err != nil {
		t.Fatal(err)
	}
	if pc.Listen != DNSProxyListen || pc.Status != DNSProxyStatus || len(pc.Fallback) != 0 || len(pc.Servers) != 2 {
		t.Fatalf("%+v", pc)
	}
	if s := pc.Servers[0]; s != (dnsproxy.Server{Proto: "doh", Host: "dns.quad9.net", Addr: "9.9.9.9", Port: 443, Path: "/dns-query"}) {
		t.Fatalf("%+v", s)
	}
	// The forwarder must accept what the generator writes.
	if _, err := dnsproxy.New(pc); err != nil {
		t.Fatal(err)
	}
}

func TestEncryptedFallbackGoesToTheISPServers(t *testing.T) {
	c := loadFull(t)
	c.DNS.Upstream = config.DNSEncrypted
	c.DNS.Encrypted = config.EncryptedDNS{Provider: config.EncDNSNova, Protocol: "dot", Servers: []string{"dns.example.com"}, Fallback: true}
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	var pc dnsproxy.Config
	_ = json.Unmarshal([]byte(out.Components["dnsproxy"][0].Content), &pc)
	if len(pc.Fallback) != 1 || pc.Fallback[0] != "127.0.0.53:53" {
		t.Fatalf("fallback %v", pc.Fallback)
	}
	if s := pc.Servers[0]; s.Addr != "" || s.Host != "dns.example.com" || s.Port != 853 {
		t.Fatalf("%+v", s)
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
			t.Errorf("%s: forwarder configured", up)
		}
		if strings.Contains(out.Components["dnsmasq"][0].Content, "5053") {
			t.Errorf("%s: dnsmasq points at the forwarder", up)
		}
	}
}

func TestDNSSECSwitch(t *testing.T) {
	c := loadFull(t)
	if conf := dnsmasqConf(t, c); strings.Contains(conf, "dnssec") {
		t.Fatal("DNSSEC is off by default")
	}
	c.DNS.DNSSEC = true
	conf := dnsmasqConf(t, c)
	if !strings.Contains(conf, "\ndnssec\n") || !strings.Contains(conf, "conf-file="+TrustAnchors+"\n") {
		t.Fatalf("DNSSEC on:\n%s", conf)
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
