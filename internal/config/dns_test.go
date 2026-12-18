package config

import (
	"strings"
	"testing"
)

func TestParseEncryptedServer(t *testing.T) {
	for in, want := range map[string]EncryptedServer{
		"dns.example.com":                         {Proto: "dot", Host: "dns.example.com", Port: 853},
		" DNS.Example.com. ":                      {Proto: "dot", Host: "dns.example.com", Port: 853},
		"tls://dns.example.com:8853":              {Proto: "dot", Host: "dns.example.com", Port: 8853},
		"tls://9.9.9.9":                           {Proto: "dot", Host: "9.9.9.9", Port: 853},
		"tls://[2620:fe::fe]:853":                 {Proto: "dot", Host: "2620:fe::fe", Port: 853},
		"2620:fe::fe":                             {Proto: "dot", Host: "2620:fe::fe", Port: 853},
		"https://dns.example.com/dns-query":       {Proto: "doh", Host: "dns.example.com", Port: 443, Path: "/dns-query"},
		"https://dns.example.com":                 {Proto: "doh", Host: "dns.example.com", Port: 443, Path: "/dns-query"},
		"https://dns.example.com:8443/a1b2c3d4e5": {Proto: "doh", Host: "dns.example.com", Port: 8443, Path: "/a1b2c3d4e5"},
		"https://[2001:db8::53]/dns-query":        {Proto: "doh", Host: "2001:db8::53", Port: 443, Path: "/dns-query"},
	} {
		got, err := ParseEncryptedServer(in)
		if err != nil || got != want {
			t.Errorf("%q: got %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "localhost", "quic://dns.example.com", "udp://9.9.9.9", "http://dns.example.com/dns-query",
		"https://user:pw@dns.example.com/dns-query", "https://dns.example.com/dns-query?dns=x",
		"tls://dns.example.com:0", "tls://dns.example.com:99999", "tls://dns.example.com/path",
		"dns example.com", "https://dns.example.com:x/dns-query",
	} {
		if s, err := ParseEncryptedServer(in); err == nil {
			t.Errorf("%q accepted as %+v", in, s)
		}
	}
}

func encryptedConfig(provider string, servers ...string) *Config {
	c := Default([]string{"eth0", "eth1"})
	c.DNS.Upstream = DNSEncrypted
	c.DNS.Encrypted = EncryptedDNS{Provider: provider, Protocol: "dot", Servers: servers}
	return c
}

func TestEncryptedDNSValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		c    *Config
		path string // "" = valid
	}{
		"cloudflare":         {encryptedConfig(EncCloudflare), ""},
		"dnsnova by name":    {encryptedConfig(EncDNSNova, "dns.example.com"), ""},
		"dnsnova by address": {encryptedConfig(EncDNSNova, "https://dns.example.com/s3cret"), ""},
		"custom mixed":       {encryptedConfig(EncCustom, "tls://a.example.net", "https://b.example.net/dns-query"), ""},
		"no provider":        {encryptedConfig("isp"), "dns.encrypted.provider"},
		"dnsnova empty":      {encryptedConfig(EncDNSNova), "dns.encrypted.servers"},
		"dnsnova blank":      {encryptedConfig(EncDNSNova, " "), "dns.encrypted.servers"},
		"dnsnova two":        {encryptedConfig(EncDNSNova, "a.example.net", "b.example.net"), "dns.encrypted.servers"},
		"custom none":        {encryptedConfig(EncCustom), "dns.encrypted.servers"},
		"custom too many":    {encryptedConfig(EncCustom, "a.example.net", "b.example.net", "c.example.net", "d.example.net", "e.example.net"), "dns.encrypted.servers"},
		"custom bad":         {encryptedConfig(EncCustom, "tls://a.example.net", "quic://b.example.net"), "dns.encrypted.servers[1]"},
		"custom twice":       {encryptedConfig(EncCustom, "a.example.net", "tls://a.example.net:853"), "dns.encrypted.servers[1]"},
	} {
		errs := fieldErrors(t, tc.c)
		if tc.path == "" && len(errs) != 0 {
			t.Errorf("%s: %v", name, errs)
		}
		if tc.path != "" {
			if _, ok := errs[tc.path]; !ok {
				t.Errorf("%s: want an error at %s, got %v", name, tc.path, errs)
			}
		}
	}
	c := encryptedConfig(EncQuad9)
	c.DNS.Encrypted.Protocol = "doq"
	if _, ok := fieldErrors(t, c)["dns.encrypted.protocol"]; !ok {
		t.Error("unknown protocol accepted")
	}
}

// Encrypted settings are kept, unchecked, while another choice is in use.
func TestEncryptedSettingsKeptWhenNotInUse(t *testing.T) {
	c := encryptedConfig(EncCustom, "quic://not-checked.example.net")
	c.DNS.Upstream = DNSAuto
	if errs := fieldErrors(t, c); len(errs) != 0 {
		t.Fatal(errs)
	}
}

func TestOlderConfigGetsEncryptedDefaults(t *testing.T) {
	c, err := Parse([]byte(`{"dns":{"upstream":"auto","servers":[],"hosts":[]}}`))
	if err != nil {
		t.Fatal(err)
	}
	e := c.DNS.Encrypted
	if e.Provider != EncCloudflare || e.Protocol != "dot" || e.Servers == nil || e.Fallback || c.DNS.DNSSEC {
		t.Fatalf("%+v dnssec=%v", e, c.DNS.DNSSEC)
	}
}

func TestEncryptedServersForProviders(t *testing.T) {
	c := encryptedConfig(EncQuad9)
	got := c.DNS.EncryptedServers()
	if len(got) != 2 || got[0] != (EncryptedServer{Proto: "dot", Host: "dns.quad9.net", Addr: "9.9.9.9", Port: 853}) {
		t.Fatalf("%+v", got)
	}
	c.DNS.Encrypted.Protocol = "doh"
	got = c.DNS.EncryptedServers()
	if got[1] != (EncryptedServer{Proto: "doh", Host: "dns.quad9.net", Addr: "149.112.112.112", Port: 443, Path: "/dns-query"}) {
		t.Fatalf("%+v", got)
	}
	for _, p := range []string{EncCloudflare, EncGoogle} {
		c := encryptedConfig(p)
		for _, s := range c.DNS.EncryptedServers() {
			if s.Addr == "" || !strings.Contains(s.Host, ".") {
				t.Errorf("%s: %+v must be reachable without looking a name up", p, s)
			}
		}
	}
	c = encryptedConfig(EncDNSNova, "https://dns.example.com/s3cret")
	if got := c.DNS.EncryptedServers(); len(got) != 1 || got[0].Addr != "" || got[0].Path != "/s3cret" {
		t.Fatalf("%+v", got)
	}
}

func TestDNSChangeNeedsNoConfirmation(t *testing.T) {
	a := Default([]string{"eth0", "eth1"})
	b := encryptedConfig(EncGoogle)
	ch := Diff(a, b)
	if len(ch) != 1 || ch[0].Section != "dns" || NeedsConfirm(ch) {
		t.Fatalf("%+v", ch)
	}
}
