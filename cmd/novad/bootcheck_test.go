package main

import (
	"net/netip"
	"testing"

	"gatenova/internal/config"
)

func TestFirstMgmtLANAddr(t *testing.T) {
	c := config.Default([]string{"eth0", "eth1"})
	c.LANs = append(c.LANs, config.LAN{
		ID:      "mgmt",
		Name:    "Management",
		Role:    config.RoleTrusted,
		VLAN:    10,
		Parent:  "eth1",
		Address: "10.10.0.1/24",
	})
	// Default: AllowLANs = ["lan"] -> picks lan IPv4.
	if got := firstMgmtLANAddr(c); got != "192.168.1.1:53" {
		t.Fatalf("default mgmt LAN = %q, want 192.168.1.1:53", got)
	}
	// Restrict management to "mgmt" only -> picks mgmt IPv4.
	c.Management.AllowLANs = []string{"mgmt"}
	if got := firstMgmtLANAddr(c); got != "10.10.0.1:53" {
		t.Fatalf("restricted mgmt LAN = %q, want 10.10.0.1:53", got)
	}
	// Management LAN with IsolateLocal=true is skipped so boot-check never gets NXDOMAIN.
	c.DNS.Groups = []config.DNSGroup{{LAN: "mgmt", IsolateLocal: true}}
	if got := firstMgmtLANAddr(c); got != "192.168.1.1:53" {
		t.Fatalf("isolated mgmt LAN should fall back to non-isolated LAN, got %q", got)
	}
	// Single-NIC / absent-LAN-NIC falls back to 127.0.0.1:53 when LAN IP is not on local host.
	localOnlyLoopback := map[netip.Addr]bool{netip.MustParseAddr("127.0.0.1"): true}
	if got := selectBootCheckDNSAddr(c, localOnlyLoopback); got != "127.0.0.1:53" {
		t.Fatalf("missing local LAN IP should fall back to 127.0.0.1:53, got %q", got)
	}
	// Nil/empty config falls back to 127.0.0.1:53.
	if got := firstMgmtLANAddr(nil); got != "127.0.0.1:53" {
		t.Fatalf("nil config = %q, want 127.0.0.1:53", got)
	}
}
