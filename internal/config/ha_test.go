package config

import (
	"strings"
	"testing"
)

func TestHAValidation(t *testing.T) {
	c := Default([]string{"eth0", "eth1"})
	c.HA = HA{
		Enabled:         true,
		Role:            HARolePrimary,
		VirtualRouterID: 51,
		Priority:        120,
		SyncInterface:   "lan",
		PeerAddress:     "192.168.1.2",
		SyncPort:        9443,
		SharedSecret:    "0123456789abcdef0123456789abcdef",
		VirtualIPs: []HAVirtualIP{
			{Interface: "lan", Address: "192.168.1.254/24"},
		},
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("valid HA config failed validation: %v", err)
	}

	// Reject short secret.
	bad := c.Clone()
	bad.HA.SharedSecret = "short"
	if err := bad.Validate(); err == nil {
		t.Error("expected error for short shared secret")
	}

	// Reject a peer or virtual IP that DHCP could hand out to a client.
	bad = c.Clone()
	bad.HA.PeerAddress = "192.168.1.100"
	if err := bad.Validate(); err == nil {
		t.Error("expected error for a peer address in the DHCP range")
	}
	bad = c.Clone()
	bad.HA.VirtualIPs[0].Address = "192.168.1.150/24"
	if err := bad.Validate(); err == nil {
		t.Error("expected error for a virtual IP in the DHCP range")
	}
	bad = c.Clone()
	bad.LANs[0].DHCP.StaticLeases = []StaticLease{{MAC: "aa:bb:cc:dd:ee:ff", IP: "192.168.1.254"}}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "static lease") {
		t.Errorf("expected error for a virtual IP used by a static lease, got %v", err)
	}

	// Reject peer address equal to router's own LAN IP.
	bad = c.Clone()
	bad.HA.PeerAddress = "192.168.1.1"
	if err := bad.Validate(); err == nil {
		t.Error("expected error when peer address equals local router IP")
	}

	// Reject VIP matching router IP or wrong prefix.
	bad = c.Clone()
	bad.HA.VirtualIPs[0].Address = "192.168.1.254/25"
	if err := bad.Validate(); err == nil {
		t.Error("expected error for VIP with mismatched prefix length")
	}

	// Reject VIP matching peer address.
	bad = c.Clone()
	bad.HA.VirtualIPs[0].Address = "192.168.1.2/24"
	if err := bad.Validate(); err == nil {
		t.Error("expected error when VIP matches peer address")
	}
}

// Rules added in 1.2.0 apply to edits, not to a config the router already
// ran: an earlier version accepted a virtual IP in the DHCP range.
func TestHAAddressInDHCPRangeOnlyRefusedForEdits(t *testing.T) {
	c := Default([]string{"eth0", "eth1"})
	c.HA = HA{
		Enabled: true, Role: HARolePrimary, VirtualRouterID: 51, Priority: 120,
		SyncInterface: "lan", PeerAddress: "192.168.1.30", SyncPort: 9443,
		SharedSecret: "0123456789abcdef0123456789abcdef",
		VirtualIPs:   []HAVirtualIP{{Interface: "lan", Address: "192.168.1.200/24"}},
	}
	c.Normalize()
	if err := c.Validate(); err == nil {
		t.Error("an edit may put the peer and the virtual IP in the DHCP range")
	}
	if err := c.ValidateSaved(); err != nil {
		t.Errorf("a saved config an earlier version accepted is refused at start-up: %v", err)
	}
	c.HA.VirtualIPs[0].Address = "192.168.1.1/24" // the router's own address: refused always
	if err := c.ValidateSaved(); err == nil {
		t.Error("ValidateSaved skipped a rule older than 1.2.0")
	}
}
