package config

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Where the LANs' DNS questions go when dnsmasq cannot answer them itself.
const (
	DNSAuto      = "auto"      // the servers the ISP hands out
	DNSCustom    = "custom"    // DNS.Servers, unencrypted
	DNSEncrypted = "encrypted" // DNS.Encrypted, over TLS or HTTPS
)

// Encrypted DNS providers.
const (
	EncCloudflare = "cloudflare"
	EncQuad9      = "quad9"
	EncGoogle     = "google"
	EncDNSNova    = "dnsnova" // the user's own DNSNova server
	EncCustom     = "custom"
)

// EncryptedDNS sends the LANs' questions over DNS over TLS (port 853) or
// DNS over HTTPS (port 443).
type EncryptedDNS struct {
	Provider string `json:"provider"`
	// Protocol for the listed providers: "dot" or "doh".
	Protocol string `json:"protocol"`
	// Servers for dnsnova (exactly one) and custom (up to four): a host
	// name (DNS over TLS), tls://host[:port] or https://host[:port]/path.
	Servers []string `json:"servers"`
	// Fallback lets queries go to the ISP's servers unencrypted when no
	// encrypted server answers. Off: names stop resolving instead.
	Fallback bool `json:"fallback"`
}

// EncryptedServer is one upstream, ready for the forwarder.
type EncryptedServer struct {
	Proto string // "dot" or "doh"
	Host  string // name the certificate must carry
	Addr  string // connect here instead of looking Host up (listed providers)
	Port  int
	Path  string // doh only
}

// The listed providers are reached at fixed addresses, so the forwarder
// never needs another DNS server to find them.
var encryptedProviders = map[string]struct {
	host  string
	addrs []string
}{
	EncCloudflare: {"cloudflare-dns.com", []string{"1.1.1.1", "1.0.0.1"}},
	EncQuad9:      {"dns.quad9.net", []string{"9.9.9.9", "149.112.112.112"}},
	EncGoogle:     {"dns.google", []string{"8.8.8.8", "8.8.4.4"}},
}

const maxCustomEncrypted = 4

// EncryptedServers lists the upstreams for the configured provider, in
// the order they are tried.
func (d *DNS) EncryptedServers() []EncryptedServer {
	e := &d.Encrypted
	if p, ok := encryptedProviders[e.Provider]; ok {
		var out []EncryptedServer
		for _, a := range p.addrs {
			s := EncryptedServer{Proto: e.Protocol, Host: p.host, Addr: a, Port: 853}
			if e.Protocol == "doh" {
				s.Port, s.Path = 443, "/dns-query"
			}
			out = append(out, s)
		}
		return out
	}
	var out []EncryptedServer
	for _, raw := range e.Servers {
		if s, err := ParseEncryptedServer(raw); err == nil {
			out = append(out, s)
		}
	}
	return out
}

// ParseEncryptedServer reads "dns.example.com", "tls://dns.example.com:853"
// or "https://dns.example.com/dns-query".
func ParseEncryptedServer(raw string) (EncryptedServer, error) {
	raw = strings.TrimSpace(raw)
	var s EncryptedServer
	switch {
	case raw == "":
		return s, fmt.Errorf("Enter a server")
	case strings.HasPrefix(raw, "https://"):
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
			return s, fmt.Errorf("Enter an address such as https://dns.example.com/dns-query")
		}
		s.Proto, s.Host, s.Port, s.Path = "doh", u.Hostname(), 443, u.EscapedPath()
		if s.Path == "" || s.Path == "/" {
			s.Path = "/dns-query"
		}
		if p := u.Port(); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				return s, fmt.Errorf("Invalid port")
			}
			s.Port = n
		}
	case strings.Contains(raw, "://") && !strings.HasPrefix(raw, "tls://"):
		return s, fmt.Errorf("Use tls:// (DNS over TLS) or https:// (DNS over HTTPS)")
	default:
		hostport := strings.TrimPrefix(raw, "tls://")
		if strings.ContainsAny(hostport, "/?#@ \t\r\n") {
			return s, fmt.Errorf("Enter a name such as dns.example.com, or tls://dns.example.com:853")
		}
		s.Proto, s.Host, s.Port = "dot", hostport, 853
		if h, p, err := splitHostPort(hostport); err == nil {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				return s, fmt.Errorf("Invalid port")
			}
			s.Host, s.Port = h, n
		}
	}
	host := strings.TrimSuffix(strings.Trim(s.Host, "[]"), ".")
	if a, err := parsePlainAddr(host); err == nil {
		s.Host = a.String()
	} else if !strings.Contains(host, ".") || !reDomain.MatchString(host) {
		return s, fmt.Errorf("Enter the server's name, e.g. dns.example.com")
	} else {
		s.Host = strings.ToLower(host)
	}
	return s, nil
}

// splitHostPort accepts host:port and [v6]:port; a bare IPv6 address has
// no port.
func splitHostPort(s string) (string, string, error) {
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end < 0 {
			return "", "", fmt.Errorf("bad address")
		}
		if rest := s[end+1:]; strings.HasPrefix(rest, ":") {
			return s[1:end], rest[1:], nil
		}
		return "", "", fmt.Errorf("no port")
	}
	if strings.Count(s, ":") != 1 {
		return "", "", fmt.Errorf("no port")
	}
	h, p, _ := strings.Cut(s, ":")
	return h, p, nil
}

// DNSFilter blocks malicious, phishing, advertising, and custom domains in
// the DNS forwarder (returning NXDOMAIN) with explicit allowlist overrides.
type DNSFilter struct {
	Enabled        bool     `json:"enabled"`
	Malware        bool     `json:"malware"`
	Ads            bool     `json:"ads"`
	CustomLists    []string `json:"custom_lists"`
	BlockedDomains []string `json:"blocked_domains"`
	AllowedDomains []string `json:"allowed_domains"`
}

const (
	maxFilterLists   = 8
	maxFilterDomains = 500
)

func (f *DNSFilter) normalize() {
	if f.CustomLists == nil {
		f.CustomLists = []string{}
	}
	if f.BlockedDomains == nil {
		f.BlockedDomains = []string{}
	}
	if f.AllowedDomains == nil {
		f.AllowedDomains = []string{}
	}
	for i := range f.CustomLists {
		f.CustomLists[i] = strings.TrimSpace(f.CustomLists[i])
	}
	for i := range f.BlockedDomains {
		f.BlockedDomains[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f.BlockedDomains[i]), "."))
	}
	for i := range f.AllowedDomains {
		f.AllowedDomains[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f.AllowedDomains[i]), "."))
	}
}

func (e *EncryptedDNS) normalize() {
	if e.Provider == "" {
		e.Provider = EncCloudflare
	}
	if e.Protocol == "" {
		e.Protocol = "dot"
	}
	if e.Servers == nil {
		e.Servers = []string{}
	}
}

func (c *Config) validateDNS(v *validator) {
	switch c.DNS.Upstream {
	case DNSAuto:
	case DNSCustom:
		if len(c.DNS.Servers) == 0 {
			v.add("dns.servers", "Enter at least one DNS server")
		}
	case DNSEncrypted:
		c.validateEncrypted(v)
	default:
		v.add("dns.upstream", "Choose where DNS questions go")
	}
	for i, s := range c.DNS.Servers {
		if _, err := parsePlainAddr(s); err != nil {
			v.add(fmt.Sprintf("dns.servers[%d]", i), "Invalid DNS server address")
		}
	}
	for i, h := range c.DNS.Hosts {
		if !reDomain.MatchString(h.Name) {
			v.add(fmt.Sprintf("dns.hosts[%d].name", i), "Invalid name")
		}
		if _, err := parsePlainAddr(h.IP); err != nil {
			v.add(fmt.Sprintf("dns.hosts[%d].ip", i), "Invalid address")
		}
	}
	c.validateDNSFilter(v)
}

func (c *Config) validateDNSFilter(v *validator) {
	f := &c.DNS.Filter
	if len(f.CustomLists) > maxFilterLists {
		v.add("dns.filter.custom_lists", "Enter at most %d custom blocklist URLs", maxFilterLists)
	}
	seenURL := map[string]bool{}
	for i, raw := range f.CustomLists {
		u, err := url.Parse(raw)
		switch {
		case err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.ContainsAny(raw, " \t\r\n"):
			v.add(fmt.Sprintf("dns.filter.custom_lists[%d]", i), "Enter a valid https:// blocklist URL")
		case seenURL[raw]:
			v.add(fmt.Sprintf("dns.filter.custom_lists[%d]", i), "Duplicate blocklist URL")
		}
		seenURL[raw] = true
	}
	checkDomains := func(field string, list []string) {
		if len(list) > maxFilterDomains {
			v.add(field, "Enter at most %d domains", maxFilterDomains)
		}
		for i, d := range list {
			if !strings.Contains(d, ".") || !reDomain.MatchString(d) {
				v.add(fmt.Sprintf("%s[%d]", field, i), "Enter a valid domain name such as ads.example.com")
			}
		}
	}
	checkDomains("dns.filter.blocked_domains", f.BlockedDomains)
	checkDomains("dns.filter.allowed_domains", f.AllowedDomains)
}

// validateEncrypted checks the encrypted settings only while they are in
// use, so switching to another choice keeps them for later.
func (c *Config) validateEncrypted(v *validator) {
	e := &c.DNS.Encrypted
	switch e.Provider {
	case EncCloudflare, EncQuad9, EncGoogle:
		if e.Protocol != "dot" && e.Protocol != "doh" {
			v.add("dns.encrypted.protocol", "Choose DNS over TLS or DNS over HTTPS")
		}
		return
	case EncDNSNova:
		if len(e.Servers) != 1 || strings.TrimSpace(e.Servers[0]) == "" {
			v.add("dns.encrypted.servers", "Enter your DNSNova server's name or its DNS over HTTPS address")
			return
		}
	case EncCustom:
		if len(e.Servers) == 0 {
			v.add("dns.encrypted.servers", "Enter at least one server")
			return
		}
		if len(e.Servers) > maxCustomEncrypted {
			v.add("dns.encrypted.servers", "Enter at most %d servers", maxCustomEncrypted)
			return
		}
	default:
		v.add("dns.encrypted.provider", "Choose a provider")
		return
	}
	seen := map[EncryptedServer]bool{}
	for i, raw := range e.Servers {
		s, err := ParseEncryptedServer(raw)
		switch {
		case err != nil:
			v.add(fmt.Sprintf("dns.encrypted.servers[%d]", i), "%s", err.Error())
		case seen[s]:
			v.add(fmt.Sprintf("dns.encrypted.servers[%d]", i), "Listed twice")
		}
		seen[s] = true
	}
}
