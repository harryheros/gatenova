package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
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
	Proto string // "dot", "doh", or "doq"
	Host  string // name the certificate must carry
	Addr  string // connect here instead of looking Host up (listed providers / pinned)
	Port  int
	Path  string // doh only
}

// RecursiveDNS resolves names directly from the root and authoritative servers
// inside DNSNova instead of forwarding queries to a third-party resolver.
// Stored alongside (never replacing) DNS.Upstream so rolling back to v1.4.1
// keeps the user's prior upstream choice.
type RecursiveDNS struct {
	Enabled           bool `json:"enabled"`
	QNameMinimisation bool `json:"qname_minimisation"`
	IPv6              bool `json:"ipv6"`
	// Fallback asks the configured upstream when authoritative servers cannot
	// be reached (never after a failed DNSSEC check).
	Fallback bool `json:"fallback"`
}

// DoQConfig enables DNS over QUIC (RFC 9250) upstream servers alongside the
// legacy EncryptedDNS fields so rolling back to v1.4.1 keeps valid DoT/DoH
// settings intact.
type DoQConfig struct {
	Enabled bool     `json:"enabled"`
	Servers []string `json:"servers,omitempty"`
}

// DNSForward sends queries under Domain (and its subdomains) directly to
// specific internal or partner DNS servers instead of public upstreams.
type DNSForward struct {
	Domain  string   `json:"domain"`
	Servers []string `json:"servers"`
}

// DNSGroup overrides DNS filtering and local-name visibility for a specific
// LAN or VLAN (matched by both subnet and link=<ifname> for IPv6 link-local).
type DNSGroup struct {
	LAN            string   `json:"lan"`
	Filter         string   `json:"filter,omitempty"`        // "" (default) | "on" | "off"
	IsolateLocal   bool     `json:"isolate_local,omitempty"` // nolocal: hide local.records and hosts_files
	BlockedDomains []string `json:"blocked_domains,omitempty"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`
}

// NODConfig enables informational tracking of newly observed domains in RAM.
type NODConfig struct {
	Enabled bool     `json:"enabled"`
	Ignore  []string `json:"ignore,omitempty"`
}

const (
	maxForwardRules   = 32
	maxForwardServers = 4
	maxGroupDomains   = 200
	maxNODIgnore      = 200
)

// UsesV2Features reports whether any additive v2.0.0 DNS capability is active.
func (d *DNS) UsesV2Features() bool {
	if d.Recursive != nil && d.Recursive.Enabled {
		return true
	}
	if d.Upstream == DNSEncrypted && d.DoQ != nil && d.DoQ.Enabled {
		return true
	}
	if len(d.Forward) > 0 || len(d.Groups) > 0 {
		return true
	}
	if d.NOD != nil && d.NOD.Enabled {
		return true
	}
	return false
}

func isUnusableUpstreamIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsMulticast() || ip.IsLinkLocalMulticast() ||
		ip == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func isReservedLocalDomain(dom string) bool {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
	return d == "invalid" || strings.HasSuffix(d, ".invalid") ||
		d == "localhost" || strings.HasSuffix(d, ".localhost")
}

func isReservedForwardDomain(dom string) bool {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
	return isReservedLocalDomain(d) || d == "resolver.arpa" || strings.HasSuffix(d, ".resolver.arpa")
}

// ParseDoQServer reads "quic://dns.example.com[:853][#1.2.3.4]".
func ParseDoQServer(raw string) (EncryptedServer, error) {
	raw = strings.TrimSpace(raw)
	var s EncryptedServer
	if raw == "" {
		return s, fmt.Errorf("Enter a DNS over QUIC server")
	}
	if !strings.HasPrefix(raw, "quic://") {
		return s, fmt.Errorf("Use quic://host[:port] for DNS over QUIC")
	}
	rest := strings.TrimPrefix(raw, "quic://")
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		pinStr := strings.TrimSpace(rest[i+1:])
		pin, err := parsePlainAddr(pinStr)
		if err != nil {
			return s, fmt.Errorf("Pinned address after # must be a valid IP")
		}
		pin = pin.Unmap()
		if isUnusableUpstreamIP(pin) {
			return s, fmt.Errorf("Pinned address after # cannot be loopback, link-local, or multicast")
		}
		s.Addr = pin.String()
		rest = rest[:i]
	}
	if strings.ContainsAny(rest, "/?@ \t\r\n") {
		return s, fmt.Errorf("Enter an address such as quic://dns.example.com or quic://dns.example.com:853")
	}
	s.Proto, s.Host, s.Port = "doq", rest, 853
	if h, p, err := splitHostPort(rest); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return s, fmt.Errorf("Invalid port")
		}
		s.Host, s.Port = h, n
	}
	host := strings.TrimSuffix(strings.Trim(s.Host, "[]"), ".")
	if a, err := parsePlainAddr(host); err == nil {
		if s.Addr != "" {
			return s, fmt.Errorf("An IP address cannot also be pinned with #")
		}
		a = a.Unmap()
		if isUnusableUpstreamIP(a) {
			return s, fmt.Errorf("Server IP cannot be loopback, link-local, or multicast")
		}
		s.Host = a.String()
	} else if !strings.Contains(host, ".") || !validDomainName(host) {
		return s, fmt.Errorf("Enter the server's name, e.g. quic://dns.example.com")
	} else {
		s.Host = strings.ToLower(host)
	}
	return s, nil
}

// DoQServers resolves the active DoQ upstream list when DoQ is enabled.
// For the "dnsnova" provider without explicit DoQ servers, it derives
// quic://<host>:853 from the configured DNSNova server.
func (d *DNS) DoQServers() []EncryptedServer {
	if d.DoQ == nil || !d.DoQ.Enabled {
		return nil
	}
	if len(d.DoQ.Servers) > 0 {
		var out []EncryptedServer
		for _, raw := range d.DoQ.Servers {
			if s, err := ParseDoQServer(raw); err == nil {
				out = append(out, s)
			}
		}
		return out
	}
	if d.Encrypted.Provider == EncDNSNova && len(d.Encrypted.Servers) > 0 {
		if base, err := ParseEncryptedServer(d.Encrypted.Servers[0]); err == nil && base.Host != "" {
			return []EncryptedServer{{Proto: "doq", Host: base.Host, Addr: base.Addr, Port: 853}}
		}
	}
	return nil
}

func (d *DNS) normalizeV2() {
	if d.DoQ != nil {
		for i := range d.DoQ.Servers {
			d.DoQ.Servers[i] = strings.TrimSpace(d.DoQ.Servers[i])
		}
	}
	for i := range d.Forward {
		d.Forward[i].Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.Forward[i].Domain), "."))
		for j := range d.Forward[i].Servers {
			d.Forward[i].Servers[j] = strings.TrimSpace(d.Forward[i].Servers[j])
		}
	}
	for i := range d.Groups {
		d.Groups[i].LAN = strings.TrimSpace(d.Groups[i].LAN)
		d.Groups[i].Filter = strings.ToLower(strings.TrimSpace(d.Groups[i].Filter))
		for j := range d.Groups[i].BlockedDomains {
			d.Groups[i].BlockedDomains[j] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.Groups[i].BlockedDomains[j]), "."))
		}
		for j := range d.Groups[i].AllowedDomains {
			d.Groups[i].AllowedDomains[j] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.Groups[i].AllowedDomains[j]), "."))
		}
	}
	if d.NOD != nil {
		for i := range d.NOD.Ignore {
			d.NOD.Ignore[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.NOD.Ignore[i]), "."))
		}
	}
	// Collapse disabled zero-value v2 pointer structs back to nil so toggling
	// a feature on then off leaves config.json clean for v1.4.1 rollback and
	// avoids spurious diff entries.
	if d.Recursive != nil && !d.Recursive.Enabled && !d.Recursive.QNameMinimisation && !d.Recursive.IPv6 && !d.Recursive.Fallback {
		d.Recursive = nil
	}
	if d.DoQ != nil && !d.DoQ.Enabled && len(d.DoQ.Servers) == 0 {
		d.DoQ = nil
	}
	if d.NOD != nil && !d.NOD.Enabled && len(d.NOD.Ignore) == 0 {
		d.NOD = nil
	}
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
		s.Host = a.Unmap().String()
	} else if !strings.Contains(host, ".") || !validDomainName(host) {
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
	selfIPs := c.dnsSelfIPs()
	for i, s := range c.DNS.Servers {
		a, err := parsePlainAddr(s)
		if err != nil {
			v.add(fmt.Sprintf("dns.servers[%d]", i), "Invalid DNS server address")
			continue
		}
		a = a.Unmap()
		if !v.saved && (isUnusableUpstreamIP(a) || selfIPs[a]) {
			v.add(fmt.Sprintf("dns.servers[%d]", i), "Cannot use loopback, link-local, multicast, or GateNova's own address as an upstream DNS server")
		}
	}
	for i, h := range c.DNS.Hosts {
		if !reDomain.MatchString(h.Name) || (!v.saved && !validDomainName(h.Name)) {
			v.add(fmt.Sprintf("dns.hosts[%d].name", i), "Invalid name")
		}
		if _, err := parsePlainAddr(h.IP); err != nil {
			v.add(fmt.Sprintf("dns.hosts[%d].ip", i), "Invalid address")
		}
	}
	c.validateDNSFilter(v)
	c.validateDNSV2(v)
}

func (c *Config) validateDNSV2(v *validator) {
	// DoQ validation (only enforced when encrypted DNS and DoQ are both active).
	if c.DNS.Upstream == DNSEncrypted && c.DNS.DoQ != nil && c.DNS.DoQ.Enabled {
		c.validateDoQ(v)
	}
	// Conditional forwarding rules.
	if len(c.DNS.Forward) > maxForwardRules {
		v.add("dns.forward", "Enter at most %d forwarding rules", maxForwardRules)
	}
	selfIPs := c.dnsSelfIPs()
	seenFwd := map[string]bool{}
	for i, fw := range c.DNS.Forward {
		p := fmt.Sprintf("dns.forward[%d]", i)
		dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fw.Domain), "."))
		if dom == "" || !validDomainName(dom) || isReservedForwardDomain(dom) {
			v.add(p+".domain", "Enter a valid domain name such as corp.example.com or 168.192.in-addr.arpa")
		} else if seenFwd[dom] {
			v.add(p+".domain", "Duplicate forwarding domain")
		}
		seenFwd[dom] = true
		if len(fw.Servers) == 0 {
			v.add(p+".servers", "Enter at least one DNS server IP")
		} else if len(fw.Servers) > maxForwardServers {
			v.add(p+".servers", "Enter at most %d servers", maxForwardServers)
		}
		for j, raw := range fw.Servers {
			ip, err := parseForwardServer(raw)
			if err != nil {
				v.add(fmt.Sprintf("%s.servers[%d]", p, j), "%s", err.Error())
				continue
			}
			if isUnusableUpstreamIP(ip) || selfIPs[ip] {
				v.add(fmt.Sprintf("%s.servers[%d]", p, j), "Cannot forward to loopback, link-local, multicast, or this router's own address")
			}
		}
	}
	// Per-LAN DNS groups.
	seenGroup := map[string]bool{}
	for i, g := range c.DNS.Groups {
		p := fmt.Sprintf("dns.groups[%d]", i)
		if g.LAN == "" || c.FindLAN(g.LAN) == nil {
			v.add(p+".lan", "Choose a configured LAN")
		} else if seenGroup[g.LAN] {
			v.add(p+".lan", "Each LAN can have at most one DNS policy")
		}
		seenGroup[g.LAN] = true
		if g.IsolateLocal && !v.saved && (len(c.LANs) > 0 && c.LANs[0].ID == g.LAN || slices.Contains(c.Management.AllowLANs, g.LAN)) {
			v.add(p+".isolate_local", "Management LANs cannot hide local DNS names")
		}
		switch g.Filter {
		case "", "on", "off":
		default:
			v.add(p+".filter", "Choose default, filtered, or unfiltered")
		}
		checkGroupDoms := func(sub string, list []string) {
			if len(list) > maxGroupDomains {
				v.add(p+"."+sub, "Enter at most %d domains", maxGroupDomains)
			}
			for j, d := range list {
				if !strings.Contains(d, ".") || !validDomainName(d) {
					v.add(fmt.Sprintf("%s.%s[%d]", p, sub, j), "Enter a valid domain name such as social.example.com")
				}
			}
		}
		checkGroupDoms("blocked_domains", g.BlockedDomains)
		checkGroupDoms("allowed_domains", g.AllowedDomains)
	}
	// Newly Observed Domains (informational).
	if c.DNS.NOD != nil {
		if len(c.DNS.NOD.Ignore) > maxNODIgnore {
			v.add("dns.nod.ignore", "Enter at most %d ignored domains", maxNODIgnore)
		}
		for i, d := range c.DNS.NOD.Ignore {
			clean := strings.TrimPrefix(d, "*.")
			if !strings.Contains(clean, ".") || !validDomainName(clean) {
				v.add(fmt.Sprintf("dns.nod.ignore[%d]", i), "Enter a valid domain name such as example.com or *.example.com")
			}
		}
	}
}

func (c *Config) validateDoQ(v *validator) {
	dq := c.DNS.DoQ
	if len(dq.Servers) == 0 {
		if c.DNS.Encrypted.Provider == EncDNSNova {
			if len(c.DNS.Encrypted.Servers) == 0 {
				v.add("dns.doq.servers", "Enter your DNSNova server first or list quic:// servers")
			}
			return
		}
		v.add("dns.doq.servers", "Enter at least one quic:// server")
		return
	}
	if len(dq.Servers) > maxCustomEncrypted {
		v.add("dns.doq.servers", "Enter at most %d servers", maxCustomEncrypted)
	}
	seen := map[EncryptedServer]bool{}
	for i, raw := range dq.Servers {
		s, err := ParseDoQServer(raw)
		switch {
		case err != nil:
			v.add(fmt.Sprintf("dns.doq.servers[%d]", i), "%s", err.Error())
		case seen[s]:
			v.add(fmt.Sprintf("dns.doq.servers[%d]", i), "Listed twice")
		}
		seen[s] = true
	}
}

func parseForwardServer(raw string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, fmt.Errorf("Enter a DNS server IP address")
	}
	if a, err := parsePlainAddr(raw); err == nil {
		return a.Unmap(), nil
	}
	h, p, err := net.SplitHostPort(raw)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("Enter an IP address or ip:port such as 10.0.0.53")
	}
	port, perr := strconv.Atoi(p)
	if perr != nil || port < 1 || port > 65535 {
		return netip.Addr{}, fmt.Errorf("Invalid port")
	}
	a, err := parsePlainAddr(h)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("Forwarding server must be an IP address")
	}
	return a.Unmap(), nil
}

func (c *Config) dnsSelfIPs() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	for i := range c.LANs {
		if p, err := netip.ParsePrefix(c.LANs[i].Address); err == nil {
			out[p.Addr().Unmap()] = true
		}
	}
	if c.WireGuard.Enabled {
		if p := c.WireGuard.Prefix(); p.IsValid() {
			out[p.Addr().Unmap()] = true
		}
	}
	if c.HA.Enabled {
		for _, vip := range c.HA.VirtualIPs {
			if p, err := netip.ParsePrefix(vip.Address); err == nil {
				out[p.Addr().Unmap()] = true
			}
		}
	}
	return out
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
			if !strings.Contains(d, ".") || !reDomain.MatchString(d) || (!v.saved && !validDomainName(d)) {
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
