package config

import "testing"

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
