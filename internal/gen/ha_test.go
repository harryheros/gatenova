package gen

import (
	"strings"
	"testing"

	"gatenova/internal/config"
)

func TestHARenders(t *testing.T) {
	c := config.Default([]string{"eth0", "eth1"})
	c.HA = config.HA{
		Enabled:         true,
		Role:            config.HARolePrimary,
		VirtualRouterID: 51,
		Priority:        120,
		Preempt:         false,
		SyncInterface:   "lan",
		PeerAddress:     "192.168.1.2",
		SyncPort:        9443,
		SharedSecret:    "super-secret-ha-cluster-key-2026",
		VirtualIPs: []config.HAVirtualIP{
			{Interface: "lan", Address: "192.168.1.254/24"},
		},
	}
	c.Normalize()
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	haFiles := out.Components["ha"]
	if len(haFiles) != 1 || haFiles[0].Path != KeepalivedPath {
		t.Fatalf("unexpected ha files: %+v", haFiles)
	}
	conf := haFiles[0].Content
	for _, want := range []string{
		"state BACKUP",
		"interface eth1",
		"virtual_router_id 51",
		"priority 120",
		"nopreempt",
		"unicast_src_ip 192.168.1.1",
		"192.168.1.2",
		"192.168.1.254/24 dev eth1",
		`notify_master "/usr/lib/gatenova/ha-event master"`,
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("keepalived.conf missing %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "auth_") {
		t.Errorf("keepalived.conf must not carry a clear-text VRRP password:\n%s", conf)
	}
	// Clients get the virtual IP as gateway and DNS server, so a takeover
	// does not strand them on the failed node.
	dm := out.Components["dnsmasq"][0].Content
	for _, want := range []string{"option:router,192.168.1.254", "option:dns-server,192.168.1.254", "dhcp-range=set:lan,"} {
		if !strings.Contains(dm, want) {
			t.Errorf("dnsmasq.conf missing %q:\n%s", want, dm)
		}
	}
	// The standby, and any node that is BACKUP, serves no DHCP.
	if s := RenderDnsmasq(c, false)[0].Content; strings.Contains(s, "dhcp-range") || strings.Contains(s, "option:router") {
		t.Errorf("DHCP rendered on a node that must not serve it:\n%s", s)
	}
	sb := c.Clone()
	sb.HA.Role = config.HARoleStandby
	if DHCPActive(sb) || !DHCPActive(c) {
		t.Error("only the primary serves DHCP before VRRP reports a state")
	}
	nft := out.Components["nft"][0].Content
	for _, want := range []string{
		`iifname "eth1" ip saddr 192.168.1.2 ip protocol 112 accept comment "HA VRRP"`,
		`iifname "eth1" ip saddr 192.168.1.2 tcp dport 9443 accept comment "HA config sync"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
}
