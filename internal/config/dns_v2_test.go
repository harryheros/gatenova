package config

import (
	"errors"
	"strings"
	"testing"
)

func TestDNSV2ValidationAndRollbackSafety(t *testing.T) {
	c := Default([]string{"eth0", "eth1"})
	c.LANs = append(c.LANs, LAN{
		ID: "guest", Name: "Guest", Role: RoleGuest, VLAN: 30, Parent: "eth1",
		Address: "10.30.0.1/24",
		DHCP:    DHCP{Enabled: true, Start: "10.30.0.100", End: "10.30.0.200", LeaseHours: 4},
	})
	c.DNS.Upstream = DNSEncrypted
	c.DNS.Encrypted = EncryptedDNS{Provider: EncDNSNova, Protocol: "dot", Servers: []string{"dns.example.com"}, Fallback: true}
	c.DNS.Recursive = &RecursiveDNS{Enabled: true, QNameMinimisation: true, IPv6: true, Fallback: true}
	c.DNS.DoQ = &DoQConfig{Enabled: true, Servers: []string{"quic://dns.example.com:853#203.0.113.10"}}
	c.DNS.Forward = []DNSForward{
		{Domain: "corp.example.com", Servers: []string{"10.0.0.53", "10.0.0.54:5353"}},
		{Domain: "168.192.in-addr.arpa", Servers: []string{"10.0.0.53"}},
	}
	c.DNS.Groups = []DNSGroup{
		{LAN: "guest", Filter: "on", IsolateLocal: true, BlockedDomains: []string{"social.example.com"}, AllowedDomains: []string{"portal.example.com"}},
	}
	c.DNS.NOD = &NODConfig{Enabled: true, Ignore: []string{"example.com", "*.cdn.example.net"}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("valid v2 DNS config rejected: %v", err)
	}
	if c.Schema != 1 {
		t.Fatalf("schema version changed to %d, must remain 1", c.Schema)
	}
	if !c.DNS.UsesV2Features() {
		t.Fatal("UsesV2Features should be true")
	}
	// Legacy fields remain strictly v1.4.1-compatible.
	if c.DNS.Upstream != DNSEncrypted || c.DNS.Encrypted.Protocol != "dot" || strings.HasPrefix(c.DNS.Encrypted.Servers[0], "quic://") {
		t.Fatalf("legacy fields polluted: %+v", c.DNS.Encrypted)
	}
}

func TestDNSV2ValidationRejectsBadInputs(t *testing.T) {
	c := Default([]string{"eth0", "eth1"})
	c.HA = HA{
		Enabled: true, Role: HARolePrimary, SyncInterface: "lan", PeerAddress: "192.168.1.2",
		SharedSecret: "0123456789abcdef0123456789abcdef",
		VirtualIPs:   []HAVirtualIP{{Interface: "lan", Address: "192.168.1.254/24"}},
	}
	c.DNS.Upstream = DNSEncrypted
	c.DNS.Encrypted = EncryptedDNS{Provider: EncCustom, Protocol: "dot", Servers: []string{"tls://dns.example.com"}}
	c.DNS.DoQ = &DoQConfig{Enabled: true, Servers: []string{"https://not-quic.example.com"}}
	c.DNS.Forward = []DNSForward{
		{Domain: "bad.invalid", Servers: []string{"127.0.0.1", "192.168.1.1", "192.168.1.254"}},
	}
	c.DNS.Groups = []DNSGroup{
		{LAN: "missing-lan", Filter: "bogus", BlockedDomains: []string{"not a domain"}},
	}
	c.DNS.NOD = &NODConfig{Enabled: true, Ignore: []string{"singlelabel"}}
	c.Normalize()

	err := c.Validate()
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected validation error, got %v", err)
	}
	paths := map[string]bool{}
	for _, e := range ve.Errors {
		paths[e.Path] = true
	}
	for _, want := range []string{
		"dns.doq.servers[0]",
		"dns.forward[0].domain",
		"dns.forward[0].servers[0]", // loopback loop
		"dns.forward[0].servers[1]", // router LAN IP loop
		"dns.forward[0].servers[2]", // HA VIP loop
		"dns.groups[0].lan",
		"dns.groups[0].filter",
		"dns.groups[0].blocked_domains[0]",
		"dns.nod.ignore[0]",
	} {
		if !paths[want] {
			t.Errorf("missing validation error for %s (got %v)", want, ve.Errors)
		}
	}
}

func TestDoQAutoDerivesFromDNSNovaProvider(t *testing.T) {
	c := Default([]string{"eth0", "eth1"})
	c.DNS.Upstream = DNSEncrypted
	c.DNS.Encrypted = EncryptedDNS{Provider: EncDNSNova, Protocol: "dot", Servers: []string{"dns.example.com"}}
	c.DNS.DoQ = &DoQConfig{Enabled: true}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("dnsnova auto-derived DoQ rejected: %v", err)
	}
	srvs := c.DNS.DoQServers()
	if len(srvs) != 1 || srvs[0].Proto != "doq" || srvs[0].Host != "dns.example.com" || srvs[0].Port != 853 {
		t.Fatalf("unexpected DoQ servers: %+v", srvs)
	}
}

func TestDNSV2AuditRegressions(t *testing.T) {
	// 1. Management LAN cannot enable IsolateLocal (would break boot-check).
	c := Default([]string{"eth0", "eth1"})
	c.DNS.Groups = []DNSGroup{{LAN: "lan", IsolateLocal: true}}
	c.Normalize()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "dns.groups[0].isolate_local") {
		t.Fatalf("expected isolate_local rejection on management LAN, got %v", err)
	}

	// 2. IPv4-mapped IPv6 loop bypasses, link-local, and reserved domains rejected.
	c = Default([]string{"eth0", "eth1"})
	c.DNS.Upstream = DNSCustom
	c.DNS.Servers = []string{"::ffff:127.0.0.1", "192.168.1.1", "fe80::1"}
	c.DNS.Forward = []DNSForward{
		{Domain: "localhost", Servers: []string{"::ffff:127.0.0.1"}},
		{Domain: "resolver.arpa", Servers: []string{"[::ffff:192.168.1.1]:53"}},
		{Domain: "bad..domain.example", Servers: []string{"224.0.0.1"}},
	}
	c.Normalize()
	err := c.Validate()
	if err == nil {
		t.Fatal("expected validation errors for IPv4-mapped loop bypass and invalid domains")
	}
	msg := err.Error()
	for _, want := range []string{
		"dns.servers[0]", "dns.servers[1]", "dns.servers[2]",
		"dns.forward[0].domain", "dns.forward[0].servers[0]",
		"dns.forward[1].domain", "dns.forward[1].servers[0]",
		"dns.forward[2].domain", "dns.forward[2].servers[0]",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing expected error path %q in %s", want, msg)
		}
	}

	// 3. Disabled zero v2 pointer structs collapse to nil on Normalize().
	c = Default([]string{"eth0", "eth1"})
	c.DNS.Recursive = &RecursiveDNS{}
	c.DNS.DoQ = &DoQConfig{}
	c.DNS.NOD = &NODConfig{}
	c.Normalize()
	if c.DNS.Recursive != nil || c.DNS.DoQ != nil || c.DNS.NOD != nil {
		t.Fatalf("expected disabled zero v2 structs to collapse to nil: rec=%v doq=%v nod=%v", c.DNS.Recursive, c.DNS.DoQ, c.DNS.NOD)
	}
	if c.DNS.UsesV2Features() {
		t.Fatalf("expected UsesV2Features() == false after collapsing disabled v2 structs")
	}
}
