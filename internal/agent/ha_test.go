package agent

import (
	"testing"
	"time"

	"gatenova/internal/config"
)

func TestHAEnvelopeCryptoAndReplay(t *testing.T) {
	secret := "cluster-secret-key-at-least-16-chars"
	now := time.Now()
	env := haEnvelope{
		Timestamp:  now.Unix(),
		NodeName:   "gw-primary",
		Role:       config.HARolePrimary,
		VRRPState:  "master",
		ConfigHash: "0123456789abcdef",
	}
	ct, err := encryptHAEnvelope(secret, env)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	got, err := decryptHAEnvelope(secret, ct, now)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if got.NodeName != "gw-primary" || got.ConfigHash != "0123456789abcdef" {
		t.Fatalf("unexpected envelope: %+v", got)
	}
	if _, err := decryptHAEnvelope("wrong-secret-key-1234", ct, now); err == nil {
		t.Error("expected authentication failure with wrong secret")
	}
	if _, err := decryptHAEnvelope(secret, ct, now.Add(5*time.Minute)); err == nil {
		t.Error("expected replay rejection for stale timestamp")
	}
}

func TestHAMergeAndSyncHash(t *testing.T) {
	primary := config.Default([]string{"eth0", "eth1"})
	primary.System.Hostname = "gw-primary"
	primary.LANs[0].Address = "192.168.1.1/24"
	primary.HA = config.HA{
		Enabled:         true,
		Role:            config.HARolePrimary,
		VirtualRouterID: 51,
		Priority:        120,
		SyncInterface:   "lan",
		PeerAddress:     "192.168.1.2",
		SyncPort:        9443,
		SharedSecret:    "0123456789abcdef0123456789abcdef",
		VirtualIPs:      []config.HAVirtualIP{{Interface: "lan", Address: "192.168.1.254/24"}},
	}
	primary.Firewall.Rules = append(primary.Firewall.Rules, config.Rule{
		ID: "r-sync", Interface: "lan", Enabled: true, Action: config.ActBlock,
		Family: "any", Protocol: "tcp", Source: "any", Destination: "any", DestPort: "23",
	})
	primary.Normalize()

	standby := config.Default([]string{"eth0", "eth1"})
	standby.System.Hostname = "gw-standby"
	standby.LANs[0].Address = "192.168.1.2/24"
	standby.HA = config.HA{
		Enabled:         true,
		Role:            config.HARoleStandby,
		VirtualRouterID: 51,
		Priority:        80,
		SyncInterface:   "lan",
		PeerAddress:     "192.168.1.1",
		SyncPort:        9443,
		SharedSecret:    "0123456789abcdef0123456789abcdef",
		VirtualIPs:      []config.HAVirtualIP{{Interface: "lan", Address: "192.168.1.254/24"}},
	}
	standby.Normalize()

	if haSyncHash(primary) == haSyncHash(standby) {
		t.Fatal("hashes should differ before rule is synced")
	}

	merged := mergeHASyncConfig(standby, primary)
	if err := merged.Validate(); err != nil {
		t.Fatalf("merged standby config failed validation: %v", err)
	}
	if merged.System.Hostname != "gw-standby" {
		t.Errorf("hostname overwritten: got %q", merged.System.Hostname)
	}
	if merged.LANs[0].Address != "192.168.1.2/24" {
		t.Errorf("standby LAN IP overwritten: got %q", merged.LANs[0].Address)
	}
	if merged.HA.Role != config.HARoleStandby || merged.HA.Priority != 80 || merged.HA.PeerAddress != "192.168.1.1" {
		t.Errorf("standby HA identity overwritten: %+v", merged.HA)
	}
	if len(merged.Firewall.Rules) != 1 || merged.Firewall.Rules[0].ID != "r-sync" {
		t.Errorf("firewall rule not synced: %+v", merged.Firewall.Rules)
	}
	if haSyncHash(primary) != haSyncHash(merged) {
		t.Errorf("hashes should match after merge: primary=%s merged=%s", haSyncHash(primary), haSyncHash(merged))
	}
}
