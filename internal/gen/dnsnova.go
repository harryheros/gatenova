package gen

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"gatenova/internal/config"
)

const (
	DNSNovaPath        = RunDir + "/dnsnova.toml"
	DNSNovaStagePath   = RunDir + "/dnsnova.toml.stage"
	DNSNovaControlSock = "/run/dnsnova/control.sock"
	DNSNovaDataDir     = "/run/dnsnova/data"
	DNSBlocklistDir    = RunDir + "/lists"

	// DNSBootCheckName is a reserved RFC 2606 local record served directly by
	// DNSNova so boot-check and reload verification can test local DNS over
	// UDP and TCP without touching libc, systemd-resolved, or the WAN.
	DNSBootCheckName = "bootcheck.gatenova.invalid"
	DNSBootCheckAddr = "127.0.0.2"
)

// DNSNovaRuntime supplies live interface and blocklist paths that cannot be
// inferred from config.json alone.
type DNSNovaRuntime struct {
	// LinkLocals maps existing LAN interface names to their live IPv6
	// link-local addresses (without zone, e.g. "fe80::1"). Interfaces that do
	// not exist yet must be omitted so DNSNova never refuses to start.
	LinkLocals map[string][]string
	// LANIPv6Prefixes lists live non-link-local IPv6 prefixes assigned to LAN
	// interfaces (e.g. from DHCPv6-PD) so clients using global IPv6 addresses
	// are accepted by access.allow.
	LANIPv6Prefixes []string
	// LANIPv6ByIf maps LAN interface names to their live non-link-local IPv6
	// prefixes so per-LAN client groups match both IPv4 and IPv6 clients.
	LANIPv6ByIf map[string][]string
	// FilterLists lists existing local blocklist files under DNSBlocklistDir
	// when DNS filtering is enabled.
	FilterLists []string
}

// DHCPLease is one active lease parsed from dnsmasq's lease file.
type DHCPLease struct {
	Expiry   int64
	MAC      string
	IP       string
	Hostname string
}

// FormatDNSNovaUpstream converts a GateNova encrypted DNS server entry into
// the exact upstream URL/spec format DNSNova expects.
func FormatDNSNovaUpstream(s config.EncryptedServer) string {
	host := strings.TrimSpace(s.Host)
	addr := strings.TrimSpace(s.Addr)
	switch s.Proto {
	case "doh":
		path := cmp.Or(s.Path, "/dns-query")
		if host != "" && addr != "" && host != addr {
			if s.Port != 0 && s.Port != 443 {
				return fmt.Sprintf("https://%s:%d%s#%s", host, s.Port, path, addr)
			}
			return fmt.Sprintf("https://%s%s#%s", host, path, addr)
		}
		target := cmp.Or(host, addr)
		if s.Port != 0 && s.Port != 443 {
			return fmt.Sprintf("https://%s%s", net.JoinHostPort(target, strconv.Itoa(s.Port)), path)
		}
		if strings.Contains(target, ":") {
			return fmt.Sprintf("https://[%s]%s", target, path)
		}
		return fmt.Sprintf("https://%s%s", target, path)
	case "doq":
		if host != "" && addr != "" && host != addr {
			if s.Port != 0 && s.Port != 853 {
				return fmt.Sprintf("quic://%s:%d#%s", host, s.Port, addr)
			}
			return fmt.Sprintf("quic://%s#%s", host, addr)
		}
		target := cmp.Or(host, addr)
		if s.Port != 0 && s.Port != 853 {
			return fmt.Sprintf("quic://%s", net.JoinHostPort(target, strconv.Itoa(s.Port)))
		}
		if strings.Contains(target, ":") {
			return fmt.Sprintf("quic://[%s]", target)
		}
		return fmt.Sprintf("quic://%s", target)
	default: // dot
		if host != "" && addr != "" && host != addr {
			if s.Port != 0 && s.Port != 853 {
				return fmt.Sprintf("tls://%s:%d#%s", host, s.Port, addr)
			}
			return fmt.Sprintf("tls://%s#%s", host, addr)
		}
		target := cmp.Or(host, addr)
		if s.Port != 0 && s.Port != 853 {
			return fmt.Sprintf("tls://%s", net.JoinHostPort(target, strconv.Itoa(s.Port)))
		}
		if strings.Contains(target, ":") {
			return fmt.Sprintf("tls://[%s]", target)
		}
		return fmt.Sprintf("tls://%s", target)
	}
}

func formatPlainUpstream(ip string) string {
	return "udp://" + net.JoinHostPort(strings.TrimSpace(ip), "53")
}

// DNSNovaListeners computes the explicit, deduplicated listener list for
// DNSNova: loopback (for router-local diagnostics), each LAN IPv4 address,
// live scoped IPv6 link-local addresses on existing LAN interfaces, active
// WireGuard address, and LAN HA virtual IPs. Never emits wildcard ":53" or
// WAN addresses.
func DNSNovaListeners(c *config.Config, rt DNSNovaRuntime) []string {
	seen := map[string]bool{}
	var out []string
	add := func(addr string) {
		if addr == "" || seen[addr] {
			return
		}
		seen[addr] = true
		out = append(out, addr)
	}

	// Router-local diagnostics (novad diag lookup and reload verification).
	add("127.0.0.1:53")

	for i := range c.LANs {
		l := &c.LANs[i]
		if p := lanPrefix(l); p.IsValid() {
			add(net.JoinHostPort(p.Addr().String(), "53"))
		}
		ifname := l.IfName()
		if lls := rt.LinkLocals[ifname]; len(lls) > 0 {
			sorted := slices.Clone(lls)
			sort.Strings(sorted)
			for _, ipStr := range sorted {
				a, err := netip.ParseAddr(strings.TrimSpace(ipStr))
				if err != nil || a.Zone() != "" || !a.Is6() || !a.IsLinkLocalUnicast() {
					continue
				}
				add(fmt.Sprintf("[%s%%%s]:53", a.Unmap().WithZone("").String(), ifname))
			}
		}
	}

	if c.WireGuard.Enabled {
		if p := c.WireGuard.Prefix(); p.IsValid() {
			add(net.JoinHostPort(p.Addr().String(), "53"))
		}
	}

	// HA virtual IPs on LAN interfaces only (never WAN VIPs). DNSNova binds
	// with IP_FREEBIND on Linux so both Primary and Standby can answer on the
	// VIP immediately after a VRRP takeover.
	if c.HA.Enabled {
		for _, vip := range c.HA.VirtualIPs {
			if c.FindLAN(vip.Interface) == nil {
				continue
			}
			if p, err := netip.ParsePrefix(vip.Address); err == nil {
				add(net.JoinHostPort(p.Addr().String(), "53"))
			}
		}
	}

	return out
}

// DNSNovaAllowList computes the [access] allow prefixes for private mode.
func DNSNovaAllowList(c *config.Config, rt DNSNovaRuntime) []string {
	seen := map[string]bool{}
	var out []string
	add := func(pfx string) {
		if pfx == "" || seen[pfx] {
			return
		}
		seen[pfx] = true
		out = append(out, pfx)
	}

	add("127.0.0.1/32")
	add("::1/128")
	add("fe80::/10")

	for i := range c.LANs {
		if p := lanPrefix(&c.LANs[i]); p.IsValid() {
			add(p.Masked().String())
		}
	}
	for _, r := range c.Routes {
		if !r.Enabled {
			continue
		}
		if p, err := netip.ParsePrefix(strings.TrimSpace(r.Destination)); err == nil && p.Bits() > 0 {
			add(p.Masked().String())
		}
	}
	if c.WireGuard.Enabled {
		if p := c.WireGuard.Prefix(); p.IsValid() {
			add(p.Masked().String())
		}
		for _, peer := range c.WireGuard.Peers {
			if !peer.Enabled {
				continue
			}
			for _, raw := range peer.Networks {
				if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.Bits() > 0 {
					add(p.Masked().String())
				}
			}
		}
	}
	if len(rt.LANIPv6Prefixes) > 0 {
		pfxs := slices.Clone(rt.LANIPv6Prefixes)
		sort.Strings(pfxs)
		for _, raw := range pfxs {
			if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.Addr().Is6() {
				add(p.Masked().String())
			}
		}
	}
	return out
}

// RenderDNSNova generates /run/gatenova/dnsnova.toml and returns both the
// generated file and the deterministic per-revision verification domain
// (rev-<hash8>.verify.gatenova.invalid) that resolves to DNSBootCheckAddr once
// DNSNova has loaded this exact configuration.
func RenderDNSNova(c *config.Config, rt DNSNovaRuntime) ([]File, string) {
	body := renderDNSNovaBody(c, rt, "")
	sum := sha256.Sum256([]byte(body))
	revName := fmt.Sprintf("rev-%x.verify.gatenova.invalid", sum[:4])
	full := renderDNSNovaBody(c, rt, revName)
	return []File{{
		Path:    DNSNovaPath,
		Content: full,
		Mode:    0o640,
		Group:   "dnsnova",
	}}, revName
}

func renderDNSNovaBody(c *config.Config, rt DNSNovaRuntime, revName string) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	w("# Generated by GateNova. Do not edit.")
	w("")
	w("[server]")
	w("mode = \"private\"")
	w("listen = %s", tomlArray(DNSNovaListeners(c, rt)))
	w("data_dir = %s", tomlString(DNSNovaDataDir))
	w("cookies = true")
	w("")

	w("[tls]")
	w("certificate = \"off\"")
	w("")

	w("[ddr]")
	w("enabled = false")
	w("")

	w("[admin]")
	w("listen = \"\"")
	w("unix_socket = %s", tomlString(DNSNovaControlSock))
	w("")

	w("[metrics]")
	w("listen = \"\"")
	w("")

	w("[status]")
	w("enabled = false")
	w("")

	w("[cache]")
	w("size = 10000")
	w("persist = \"off\"")
	w("prefetch = true")
	w("serve_stale = \"24h\"")
	w("")

	w("[access]")
	w("allow = %s", tomlArray(DNSNovaAllowList(c, rt)))
	w("deny = []")
	w("")

	// Private router deployment: disable per-client/network/global rate limits
	// so busy LAN clients or downstream internal resolvers are never throttled.
	w("[limits]")
	w("client_qps = 0")
	w("prefix_qps = 0")
	w("global_qps = 0")
	w("client_connections = 0")
	w("rrl_rate = 0")
	w("")

	var primary, fallback []string
	switch c.DNS.Upstream {
	case config.DNSEncrypted:
		if doq := c.DNS.DoQServers(); len(doq) > 0 {
			for _, s := range doq {
				primary = append(primary, FormatDNSNovaUpstream(s))
			}
		} else {
			for _, s := range c.DNS.EncryptedServers() {
				primary = append(primary, FormatDNSNovaUpstream(s))
			}
		}
		if c.DNS.Encrypted.Fallback {
			fallback = append(fallback, "udp://127.0.0.53:53")
		}
	case config.DNSCustom:
		for _, s := range c.DNS.Servers {
			primary = append(primary, formatPlainUpstream(s))
		}
	default:
		primary = []string{"udp://127.0.0.53:53"}
	}
	if len(primary) == 0 {
		primary = []string{"udp://127.0.0.53:53"}
	}

	w("[upstream]")
	w("primary = %s", tomlArray(primary))
	w("fallback = %s", tomlArray(fallback))
	w("bootstrap = [\"127.0.0.53:53\"]")
	w("parallel = 2")
	w("timeout = \"3s\"")
	w("fallback_delay = \"1.5s\"")
	w("")

	w("[recursion]")
	if c.DNS.Recursive != nil && c.DNS.Recursive.Enabled {
		w("enabled = true")
		w("dnssec = %t", c.DNS.DNSSEC)
		w("qname_minimisation = %t", c.DNS.Recursive.QNameMinimisation)
		w("ipv6 = %t", c.DNS.Recursive.IPv6)
		w("fallback = %t", c.DNS.Recursive.Fallback)
	} else {
		w("enabled = false")
		// DNSNova validates DNSSEC only in recursive mode; keep c.DNS.DNSSEC
		// preserved in config.json for recursion or rollback to 1.4.1.
		w("dnssec = false")
	}
	w("")

	w("[filter]")
	if c.DNS.Filter.Enabled {
		lists := slices.Clone(rt.FilterLists)
		sort.Strings(lists)
		w("enabled = true")
		w("all = true")
		w("lists = %s", tomlArray(lists))
		w("block = %s", tomlArray(c.DNS.Filter.BlockedDomains))
		w("allow = %s", tomlArray(c.DNS.Filter.AllowedDomains))
		w("update_interval = \"24h\"")
	} else {
		w("enabled = false")
		w("lists = []")
	}
	w("")

	records := []string{DNSBootCheckName + " " + DNSBootCheckAddr}
	if revName != "" {
		records = append(records, revName+" "+DNSBootCheckAddr)
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.System.Domain), "."))
	var localDomains, allowPrivate []string
	if domain != "" {
		localDomains = []string{domain}
		// DNSNova requires multi-label domains in local.allow_private; single-label
		// local domains such as "lan" are already exempt from rebinding checks.
		if strings.Contains(domain, ".") {
			allowPrivate = []string{domain}
		}
	}
	var forwards []string
	for _, fw := range c.DNS.Forward {
		if fw.Domain == "" || len(fw.Servers) == 0 {
			continue
		}
		forwards = append(forwards, fw.Domain+" "+strings.Join(fw.Servers, " "))
	}

	w("[local]")
	w("records = %s", tomlArray(records))
	w("hosts_files = %s", tomlArray([]string{HostsPath}))
	w("domains = %s", tomlArray(localDomains))
	w("block_single_label = true")
	if len(forwards) > 0 {
		w("forward = %s", tomlArray(forwards))
	}
	w("rebinding_protection = true")
	w("allow_private = %s", tomlArray(allowPrivate))
	w("")

	if groups := renderDNSNovaGroups(c, rt); len(groups) > 0 {
		w("[clients]")
		w("groups = %s", tomlArray(groups))
		w("")
	}

	w("[stats]")
	w("retention = \"24h\"")
	w("domain_lists = true")
	w("per_client = true")
	w("")

	w("[log]")
	w("query_days = 0")
	w("query_full_ip = false")
	w("")

	w("[nod]")
	if c.DNS.NOD != nil && c.DNS.NOD.Enabled {
		w("enabled = true")
		w("learn = \"24h\"")
		w("alert = false")
		w("ignore = %s", tomlArray(c.DNS.NOD.Ignore))
		w("full_ip = false")
	} else {
		w("enabled = false")
	}
	w("")

	w("[alerts]")
	w("enabled = false")

	return b.String()
}

func renderDNSNovaGroups(c *config.Config, rt DNSNovaRuntime) []string {
	var out []string
	seenPfx := map[netip.Prefix]bool{}
	for _, g := range c.DNS.Groups {
		l := c.FindLAN(g.LAN)
		if l == nil {
			continue
		}
		ifname := l.IfName()
		parts := []string{l.ID}
		if p := lanPrefix(l); p.IsValid() {
			norm := netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
			if !seenPfx[norm] {
				seenPfx[norm] = true
				parts = append(parts, norm.String())
			}
			// Include enabled static routes whose gateway lies inside this LAN
			// so devices behind a downstream router inherit the LAN's DNS
			// policy (filtering and nolocal isolation) instead of bypassing it.
			for _, r := range c.Routes {
				if !r.Enabled {
					continue
				}
				gw, err := netip.ParseAddr(strings.TrimSpace(r.Gateway))
				if err != nil || !gw.Is4() || !p.Contains(gw.Unmap()) {
					continue
				}
				dst, err := netip.ParsePrefix(strings.TrimSpace(r.Destination))
				if err != nil || !dst.Addr().Is4() || dst.Bits() == 0 {
					continue
				}
				dstNorm := netip.PrefixFrom(dst.Addr().Unmap(), dst.Bits()).Masked()
				if !seenPfx[dstNorm] {
					seenPfx[dstNorm] = true
					parts = append(parts, dstNorm.String())
				}
			}
		}
		if v6s := rt.LANIPv6ByIf[ifname]; len(v6s) > 0 {
			sorted := slices.Clone(v6s)
			sort.Strings(sorted)
			for _, raw := range sorted {
				p, err := netip.ParsePrefix(strings.TrimSpace(raw))
				if err != nil || !p.Addr().Is6() {
					continue
				}
				norm := netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
				if !seenPfx[norm] {
					seenPfx[norm] = true
					parts = append(parts, norm.String())
				}
			}
		}
		parts = append(parts, "link="+ifname)
		switch g.Filter {
		case "on":
			parts = append(parts, "filter")
		case "off":
			parts = append(parts, "nofilter")
		}
		if g.IsolateLocal {
			parts = append(parts, "nolocal")
		}
		if len(g.BlockedDomains) > 0 {
			parts = append(parts, "block="+strings.Join(g.BlockedDomains, ","))
		}
		if len(g.AllowedDomains) > 0 {
			parts = append(parts, "allow="+strings.Join(g.AllowedDomains, ","))
		}
		out = append(out, strings.Join(parts, " "))
	}
	return out
}

// tomlString encodes s as a TOML 1.0 basic string, avoiding Go-only escapes
// (\a, \v, \xNN) that TOML 1.0 parsers reject.
func tomlString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func tomlArray(xs []string) string {
	if len(xs) == 0 {
		return "[]"
	}
	quoted := make([]string, len(xs))
	for i, x := range xs {
		quoted[i] = tomlString(x)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// ParseDHCPLeases reads active leases from a dnsmasq lease file. Expired
// leases (expiry > 0 and expiry <= now.Unix()) and malformed lines are skipped.
func ParseDHCPLeases(raw []byte, now time.Time) []DHCPLease {
	nowSec := now.Unix()
	var out []DHCPLease
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		exp, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			continue
		}
		if exp > 0 && nowSec > 0 && exp <= nowSec {
			continue
		}
		ip, err := netip.ParseAddr(f[2])
		if err != nil || ip.Zone() != "" {
			continue
		}
		host := f[3]
		if host == "*" {
			host = ""
		}
		out = append(out, DHCPLease{
			Expiry:   exp,
			MAC:      strings.ToLower(f[1]),
			IP:       ip.Unmap().String(),
			Hostname: host,
		})
	}
	return out
}

// sanitizeHostLabel validates and normalizes an untrusted hostname (such as
// one sent by a DHCP client). Returns "" if invalid or reserved.
func sanitizeHostName(raw string, allowDots bool) string {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if name == "" || len(name) > 253 || name == "*" {
		return ""
	}
	if strings.HasSuffix(name, ".invalid") || name == "invalid" || name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return ""
	}
	if !allowDots && strings.Contains(name, ".") {
		// Take only valid single-label hostnames from DHCP clients; if a
		// client sent an FQDN matching the local domain, the caller strips the
		// domain before calling sanitizeHostName.
		return ""
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return ""
			}
		}
	}
	return name
}

func broadcast4Prefix(pfx netip.Prefix) netip.Addr {
	b := pfx.Masked().Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	if pfx.Bits() < 32 {
		v |= uint32(0xffffffff) >> uint(pfx.Bits())
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// RenderHosts builds the deterministic /run/gatenova/hosts file read by
// DNSNova's local.hosts_files watcher. Precedence (highest first):
//  1. Router hostname on each LAN
//  2. Custom DNS host entries (config.DNS.Hosts)
//  3. Static DHCP reservations with names
//  4. Active DHCP leases with valid hostnames inside DHCP-served LAN subnets
//
// Hostnames are grouped by canonical IP onto a single line in precedence order
// so the highest-precedence FQDN is the sole canonical PTR answer and any
// secondary names for the same IP are emitted as aliases on that same line.
func RenderHosts(c *config.Config, leases []DHCPLease) string {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.System.Domain), "."))
	if domain == "invalid" || strings.HasSuffix(domain, ".invalid") || domain == "localhost" || strings.HasSuffix(domain, ".localhost") {
		domain = ""
	}
	var b strings.Builder
	b.WriteString("# Generated by GateNova. Do not edit.\n")

	claimed := map[string]bool{}
	var ipOrder []string
	ipNames := map[string][]string{}
	ipHasName := map[string]map[string]bool{}
	emit := func(ipStr string, names []string) {
		if len(names) == 0 {
			return
		}
		if _, exists := ipNames[ipStr]; !exists {
			ipOrder = append(ipOrder, ipStr)
			ipHasName[ipStr] = map[string]bool{}
		}
		for _, n := range names {
			if !ipHasName[ipStr][n] {
				ipHasName[ipStr][n] = true
				ipNames[ipStr] = append(ipNames[ipStr], n)
			}
		}
	}

	expand := func(name string) []string {
		if domain != "" && !strings.Contains(name, ".") {
			return []string{name + "." + domain, name}
		}
		return []string{name}
	}

	// 1. Router hostname on every LAN.
	routerHost := sanitizeHostName(c.System.Hostname, false)
	if routerHost != "" {
		names := expand(routerHost)
		for _, n := range names {
			claimed[n] = true
		}
		for i := range c.LANs {
			if p := lanPrefix(&c.LANs[i]); p.IsValid() {
				emit(p.Addr().String(), names)
			}
		}
	}

	// 2. Custom DNS hosts (c.DNS.Hosts) — always honored and claim their names
	// so DHCP leases cannot hijack managed names.
	for _, h := range c.DNS.Hosts {
		ip, err := netip.ParseAddr(strings.TrimSpace(h.IP))
		if err != nil || ip.Zone() != "" {
			continue
		}
		raw := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h.Name), "."))
		if domain != "" && strings.HasSuffix(raw, "."+domain) {
			short := strings.TrimSuffix(raw, "."+domain)
			if short != "" && !strings.Contains(short, ".") {
				raw = short
			}
		}
		name := sanitizeHostName(raw, true)
		if name == "" {
			continue
		}
		names := expand(name)
		for _, n := range names {
			claimed[n] = true
		}
		emit(ip.Unmap().String(), names)
	}

	// 3. Static DHCP reservations on non-relaying LANs.
	for i := range c.LANs {
		l := &c.LANs[i]
		if l.DHCP.Relays() {
			continue
		}
		for _, sl := range l.DHCP.StaticLeases {
			if sl.Name == "" {
				continue
			}
			ip, err := netip.ParseAddr(strings.TrimSpace(sl.IP))
			if err != nil || ip.Zone() != "" {
				continue
			}
			raw := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sl.Name), "."))
			if domain != "" {
				raw = strings.TrimSuffix(raw, "."+domain)
			}
			name := sanitizeHostName(raw, false)
			if name == "" {
				continue
			}
			names := expand(name)
			if slices.ContainsFunc(names, func(n string) bool { return claimed[n] }) {
				continue
			}
			for _, n := range names {
				claimed[n] = true
			}
			emit(ip.Unmap().String(), names)
		}
	}

	// 4. Active DHCP leases whose IP is a valid host inside a DHCP-served LAN
	// subnet (excluding router gateway, network, and broadcast addresses).
	var lanPrefixes []netip.Prefix
	for i := range c.LANs {
		if !c.LANs[i].DHCP.Serves() {
			continue
		}
		if p := lanPrefix(&c.LANs[i]); p.IsValid() && p.Addr().Is4() {
			lanPrefixes = append(lanPrefixes, p)
		}
	}
	inServedLAN := func(a netip.Addr) bool {
		if !a.Is4() {
			return false
		}
		for _, p := range lanPrefixes {
			if p.Contains(a) && a != p.Addr() && a != p.Masked().Addr() && a != broadcast4Prefix(p) {
				return true
			}
		}
		return false
	}

	sortedLeases := slices.Clone(leases)
	sort.Slice(sortedLeases, func(i, j int) bool {
		if sortedLeases[i].IP != sortedLeases[j].IP {
			return sortedLeases[i].IP < sortedLeases[j].IP
		}
		return sortedLeases[i].MAC < sortedLeases[j].MAC
	})

	for _, ls := range sortedLeases {
		if ls.Hostname == "" {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(ls.IP))
		if err != nil || ip.Zone() != "" || !inServedLAN(ip.Unmap()) {
			continue
		}
		raw := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ls.Hostname), "."))
		if domain != "" {
			raw = strings.TrimSuffix(raw, "."+domain)
		}
		name := sanitizeHostName(raw, false)
		if name == "" {
			continue
		}
		names := expand(name)
		if slices.ContainsFunc(names, func(n string) bool { return claimed[n] }) {
			continue
		}
		for _, n := range names {
			claimed[n] = true
		}
		emit(ip.Unmap().String(), names)
	}

	for _, ipStr := range ipOrder {
		b.WriteString(ipStr)
		b.WriteByte(' ')
		b.WriteString(strings.Join(ipNames[ipStr], " "))
		b.WriteByte('\n')
	}

	return b.String()
}
