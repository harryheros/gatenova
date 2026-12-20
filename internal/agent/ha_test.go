package agent

import (
	"strings"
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

func TestHAEnvelopeReplayRejected(t *testing.T) {
	secret := "cluster-secret-key-at-least-16-chars"
	a := &Agent{ha: newHAState()}
	ct, err := encryptHAEnvelope(secret, haEnvelope{Timestamp: time.Now().Unix(), NodeName: "gw-primary"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.openHAEnvelope(secret, ct); err != nil {
		t.Fatalf("first delivery rejected: %v", err)
	}
	if _, err := a.openHAEnvelope(secret, ct); err == nil {
		t.Fatal("a replayed envelope was accepted")
	}
}

// TestHAFailoverPausesAndDHCPFollowsMaster: handing over pauses VRRP on
// this node whatever the preempt setting, and DHCP runs only on the MASTER.
func TestHAFailoverPausesAndDHCPFollowsMaster(t *testing.T) {
	a, _ := newFaulty(t)
	c := a.State().Candidate.Clone()
	c.HA = config.HA{Enabled: true, Role: config.HARolePrimary, Preempt: true, SyncInterface: c.LANs[0].ID,
		PeerAddress: "192.168.1.2", SharedSecret: "0123456789abcdef0123456789abcdef",
		VirtualIPs: []config.HAVirtualIP{{Interface: c.LANs[0].ID, Address: "192.168.1.254/24"}}}
	c.Normalize()
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	dhcp := func() string {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.applied.Components["dnsmasq"][0].Content
	}
	if s := dhcp(); !strings.Contains(s, "dhcp-range") || !strings.Contains(s, "option:router,192.168.1.254") {
		t.Fatalf("the primary should serve DHCP with the virtual IP as gateway:\n%s", s)
	}
	st, err := a.FailoverHA("admin")
	if err != nil || !st.Maintenance || st.VRRPState != "maintenance" {
		t.Fatalf("failover = %+v, %v", st, err)
	}
	a.syncHADHCP()
	if strings.Contains(dhcp(), "dhcp-range") {
		t.Fatal("a paused node still serves DHCP")
	}
	if _, err := a.FailoverHA("admin"); err == nil {
		t.Error("a second hand-over should be refused")
	}
	a.SetHAState("master") // keepalived on its way down must not unpause
	if !a.HAStatus().Maintenance {
		t.Fatal("a VRRP report ended the pause")
	}
	if _, err := a.ResumeHA("admin"); err != nil {
		t.Fatal(err)
	}
	a.SetHAState("backup")
	a.syncHADHCP()
	if strings.Contains(dhcp(), "dhcp-range") {
		t.Fatal("a BACKUP node serves DHCP")
	}
	a.SetHAState("master")
	a.syncHADHCP()
	if !strings.Contains(dhcp(), "dhcp-range") {
		t.Fatal("the MASTER does not serve DHCP")
	}
}

// IPTV follows the Primary, but the set-top box plugs into a port of each
// node: a Standby keeps its own, and takes the Primary's while it has none.
func TestHASyncKeepsLocalIPTVPort(t *testing.T) {
	primary := config.Default([]string{"eth0", "eth1", "eth2"})
	primary.LANs[0].Devices = []string{"eth1"}
	primary.IPTV = config.IPTV{Enabled: true, WAN: "wan1", VLAN: 600, Port: "eth2"}
	standby := config.Default([]string{"enp1s0", "enp2s0", "enp3s0", "enp4s0"})
	standby.LANs[0].Devices = []string{"enp2s0"}
	standby.IPTV = config.IPTV{Port: "enp4s0"}

	merged := mergeHASyncConfig(standby, primary)
	if got := merged.IPTV; !got.Enabled || got.VLAN != 600 || got.WAN != "wan1" || got.Port != "enp4s0" {
		t.Errorf("merged IPTV = %+v", got)
	}
	if haSyncHash(primary) != haSyncHash(merged) {
		t.Error("the set-top box port should not count as a difference")
	}
	standby.IPTV.Port = ""
	if got := mergeHASyncConfig(standby, primary).IPTV.Port; got != "eth2" {
		t.Errorf("Standby without a port of its own got %q", got)
	}
}
