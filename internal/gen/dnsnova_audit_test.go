package gen

import (
	"strings"
	"testing"

	"gatenova/internal/config"
)

func TestRenderDNSNovaDeduplicatesIPv6PrefixesAndEscapesTOML(t *testing.T) {
	c := config.Default([]string{"eth0", "eth1", "eth2"})
	c.LANs = append(c.LANs, config.LAN{
		ID: "guest", Name: "Guest", Role: config.RoleGuest, Devices: []string{"eth2"},
		Address: "192.168.30.1/24",
		DHCP:    config.DHCP{Enabled: true, Start: "192.168.30.20", End: "192.168.30.250", LeaseHours: 12},
	})
	c.DNS.Groups = []config.DNSGroup{
		{LAN: "lan", Filter: "on"},
		{LAN: "guest", Filter: "on", IsolateLocal: true},
	}
	rt := DNSNovaRuntime{
		LinkLocals: map[string][]string{"eth1": {"fe80::1", "fe80::2%eth1"}}, // zoned entry ignored
		LANIPv6ByIf: map[string][]string{
			"eth1": {"2001:db8:1::/64", "2001:db8:1::/64"}, // duplicate within same LAN
			"eth2": {"2001:db8:1::/64", "2001:db8:2::/64"}, // overlapping across LANs
		},
	}
	files, _ := RenderDNSNova(c, rt)
	body := files[0].Content
	if strings.Count(body, "2001:db8:1::/64") != 1 {
		t.Fatalf("expected duplicate IPv6 /64 prefix emitted only once in groups:\n%s", body)
	}
	if strings.Contains(body, "%eth1%eth1") {
		t.Fatalf("malformed double zone emitted:\n%s", body)
	}
	if got := tomlString("a\x00\a\v\x1b\x7fb"); got != `"a\u0000\u0007\u000B\u001B\u007Fb"` {
		t.Fatalf("tomlString emitted non-TOML-1.0 escape: %s", got)
	}
}

func TestRenderHostsCanonicalPTRGroupingAndLeaseSafety(t *testing.T) {
	c := config.Default([]string{"eth0", "eth1"})
	c.DNS.Hosts = []config.HostEntry{
		{Name: "nas.lan", IP: "192.168.1.10"},
		{Name: "storage.lan", IP: "192.168.1.10"},
		{Name: "evil.localhost", IP: "192.168.1.99"},
	}
	leases := []DHCPLease{
		{Expiry: 9999999999, MAC: "aa:bb:cc:00:00:01", IP: "192.168.1.10", Hostname: "untrusted-dhcp"},
		{Expiry: 9999999999, MAC: "aa:bb:cc:00:00:02", IP: "192.168.1.1", Hostname: "hijack-router"},
		{Expiry: 9999999999, MAC: "aa:bb:cc:00:00:03", IP: "192.168.1.255", Hostname: "hijack-bcast"},
	}
	out := RenderHosts(c, leases)
	if strings.Contains(out, "evil.localhost") || strings.Contains(out, "hijack-router") || strings.Contains(out, "hijack-bcast") {
		t.Fatalf("reserved/router/broadcast name leaked into hosts:\n%s", out)
	}
	// All names for 192.168.1.10 must be grouped onto ONE line with nas.lan first (sole canonical PTR) + short alias nas.
	var linesFor10 []string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "192.168.1.10 ") {
			linesFor10 = append(linesFor10, line)
		}
	}
	if len(linesFor10) != 1 {
		t.Fatalf("expected exactly one hosts line for 192.168.1.10, got %d:\n%s", len(linesFor10), out)
	}
	if !strings.HasPrefix(linesFor10[0], "192.168.1.10 nas.lan nas ") {
		t.Fatalf("expected nas.lan canonical + short alias nas first, got: %q", linesFor10[0])
	}
}
