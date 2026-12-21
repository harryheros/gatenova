package agent

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

// neighSys answers `ip -j -s neigh show` and the lease file like a router
// would, and acts as a real (not dry) system.
type neighSys struct {
	*Dry
	neigh, leases string
}

func (neighSys) DryRun() bool { return false }
func (n neighSys) Run(name string, args ...string) (string, error) {
	if name == "ip" && slices.Contains(args, "neigh") {
		return n.neigh, nil
	}
	return "", nil
}
func (n neighSys) ReadFile(path string) ([]byte, error) {
	if path == gen.LeaseFile {
		return []byte(n.leases), nil
	}
	return n.Dry.ReadFile(path)
}

// A neighbor entry the kernel calls STALE can be hours old: in a small
// network nothing removes it. Only devices heard from recently count as
// online, IPv6-only devices are listed, and a device's IPv6 addresses
// are shown with it.
func TestDeviceStates(t *testing.T) {
	cfg := config.Default([]string{"eth0", "eth1"})
	br := cfg.LANs[0].IfName()
	neigh := `[
	 {"dst":"192.168.1.10","dev":"` + br + `","lladdr":"aa:00:00:00:00:01","confirmed":3,"state":["REACHABLE"]},
	 {"dst":"2001:db8::10","dev":"` + br + `","lladdr":"aa:00:00:00:00:01","confirmed":3,"state":["REACHABLE"]},
	 {"dst":"fe80::a8ff:fe00:1","dev":"` + br + `","lladdr":"aa:00:00:00:00:01","confirmed":3,"state":["STALE"]},
	 {"dst":"192.168.1.11","dev":"` + br + `","lladdr":"aa:00:00:00:00:02","confirmed":240,"state":["STALE"]},
	 {"dst":"192.168.1.12","dev":"` + br + `","lladdr":"AA:00:00:00:00:03","confirmed":20000,"state":["STALE"]},
	 {"dst":"192.168.1.13","dev":"` + br + `","state":["FAILED"]},
	 {"dst":"2001:db8::14","dev":"` + br + `","lladdr":"aa:00:00:00:00:04","confirmed":1,"router":true,"state":["DELAY"]},
	 {"dst":"203.0.113.1","dev":"eth0","lladdr":"aa:00:00:00:00:09","confirmed":1,"state":["REACHABLE"]}
	]`
	leases := "1999999999 aa:00:00:00:00:05 192.168.1.15 tv *\n"
	devs := Devices(neighSys{&Dry{Root: t.TempDir()}, neigh, leases}, cfg)
	got := map[string]Device{}
	for _, d := range devs {
		got[d.MAC] = d
	}
	want := map[string]string{
		"aa:00:00:00:00:01": DeviceActive,
		"aa:00:00:00:00:02": DeviceIdle,    // quiet for four minutes
		"aa:00:00:00:00:03": DeviceOffline, // last heard from hours ago
		"aa:00:00:00:00:04": DeviceActive,  // IPv6 only
		"aa:00:00:00:00:05": DeviceOffline, // a lease, never seen
	}
	for mac, st := range want {
		d, ok := got[mac]
		if !ok {
			t.Errorf("%s not listed", mac)
			continue
		}
		if d.State != st || d.Online != (st != DeviceOffline) {
			t.Errorf("%s: state %s online %v, want %s", mac, d.State, d.Online, st)
		}
	}
	if _, ok := got["aa:00:00:00:00:09"]; ok {
		t.Error("a neighbor on the WAN is not a LAN device")
	}
	if d := got["aa:00:00:00:00:01"]; d.IP != "192.168.1.10" || !slices.Equal(d.IPv6, []string{"2001:db8::10"}) {
		t.Errorf("addresses = %s %v, want the IPv4 and the global IPv6 (not link-local)", d.IP, d.IPv6)
	}
	if d := got["aa:00:00:00:00:04"]; d.IP != "" || !slices.Equal(d.IPv6, []string{"2001:db8::14"}) {
		t.Errorf("IPv6-only device: %s %v", d.IP, d.IPv6)
	}
	if len(devs) != 5 {
		t.Errorf("%d devices, want 5", len(devs))
	}
}

// A device without a hostname is named after its card's maker, also
// when the block was registered after July 2024 (dc:90:09).
func TestDeviceVendor(t *testing.T) {
	cfg := config.Default([]string{"eth0", "eth1"})
	br := cfg.LANs[0].IfName()
	want := map[string]string{
		"dc:90:09:00:00:01": "Intel",
		"00:1b:21:00:00:02": "Intel",
		"00:00:0c:00:00:03": "Cisco",
		"64:62:66:20:00:04": "Protectli",
		"da:a1:19:00:00:05": "Private MAC",
	}
	var neigh []string
	for mac := range want {
		neigh = append(neigh, `{"dst":"192.168.1.`+strconv.Itoa(20+len(neigh))+`","dev":"`+br+`","lladdr":"`+mac+`","confirmed":3,"state":["REACHABLE"]}`)
	}
	devs := Devices(neighSys{&Dry{Root: t.TempDir()}, "[" + strings.Join(neigh, ",") + "]", ""}, cfg)
	if len(devs) != len(want) {
		t.Errorf("%d devices, want %d", len(devs), len(want))
	}
	for _, d := range devs {
		if d.Vendor != want[d.MAC] {
			t.Errorf("%s: vendor %q, want %q", d.MAC, d.Vendor, want[d.MAC])
		}
	}
}

// A host sharing one MAC across multiple VLANs (for example a hypervisor or
// trunked NIC) must appear once per LAN without one VLAN hiding the other.
func TestDeviceSameMACAcrossVLANs(t *testing.T) {
	cfg := config.Default([]string{"eth0", "eth1"})
	cfg.LANs = append(cfg.LANs, config.LAN{
		ID: "guest", Name: "Guest", Role: config.RoleGuest,
		VLAN: 30, Parent: cfg.LANs[0].IfName(), Address: "10.30.0.1/24",
	})
	br := cfg.LANs[0].IfName()
	neigh := `[
	 {"dst":"10.30.0.50","dev":"vl-guest","lladdr":"42:ea:c4:87:7c:fc","confirmed":80,"state":["STALE"]},
	 {"dst":"192.168.1.50","dev":"` + br + `","lladdr":"42:ea:c4:87:7c:fc","confirmed":2,"state":["REACHABLE"]}
	]`
	devs := Devices(neighSys{&Dry{Root: t.TempDir()}, neigh, ""}, cfg)
	if len(devs) != 2 {
		t.Fatalf("got %d devices (%+v), want 2", len(devs), devs)
	}
	byLAN := map[string]Device{}
	for _, d := range devs {
		byLAN[d.LAN] = d
	}
	if byLAN["lan"].IP != "192.168.1.50" || byLAN["lan"].State != DeviceActive {
		t.Errorf("lan device = %+v", byLAN["lan"])
	}
	if byLAN["guest"].IP != "10.30.0.50" || byLAN["guest"].State != DeviceIdle {
		t.Errorf("guest device = %+v", byLAN["guest"])
	}
}

func TestParseFirewallStatsAndLogClear(t *testing.T) {
	nft := `
table inet gatenova {
	chain input {
		iifname @mgmt_ifs tcp dport { 80, 443 } counter packets 40 bytes 24000 accept comment "anti-lockout"
		iifname @lan_ifs udp dport { 53, 67 } counter packets 15 bytes 1200 accept comment "essential:dns-dhcp"
		iifname @lan_ifs tcp dport 53 counter packets 5 bytes 400 accept comment "essential:dns"
		counter packets 100 bytes 6400 comment "default-drop"
	}
	chain forward {
		iifname "eth0" ip daddr 192.168.1.10 tcp dport 443 ct status dnat counter packets 50 bytes 40000 accept comment "forward:pf-nas"
		counter packets 250 bytes 18000 comment "default-drop"
	}
	chain wan_guard {
		ip saddr @lan_nets4 counter packets 12 bytes 720 drop comment "spoofed: a local network from the internet"
		iifname "eth0" ip saddr @private4 ip saddr != @wan_nets4 counter packets 8 bytes 480 drop comment "private source on wan1"
	}
	chain rules_lan {
		meta nfproto ipv4 meta l4proto tcp th dport 23 counter packets 3 bytes 180 drop comment "rule:r-telnet"
		meta nfproto ipv6 meta l4proto tcp th dport 23 counter packets 2 bytes 120 drop comment "rule:r-telnet"
		oifname "vl-guest" counter packets 4 bytes 240 drop comment "policy:guest-isolated:lan"
		counter packets 900 bytes 810000 accept comment "policy:trusted:lan"
	}
	chain rules_wan1 {
		counter packets 75 bytes 4500 drop comment "default-drop:wan1"
	}
}
`
	st := parseFirewallStats(nft)
	if st.DefaultDrop.Packets != 429 || st.DefaultDrop.Bytes != 29140 {
		t.Errorf("default drop = %+v, want 429/29140", st.DefaultDrop)
	}
	if st.WanGuard.Packets != 20 || st.WanGuard.Bytes != 1200 {
		t.Errorf("wan guard = %+v, want 20/1200", st.WanGuard)
	}
	if got := st.System["anti-lockout"]; got.Packets != 40 {
		t.Errorf("anti-lockout = %+v, want 40", got)
	}
	if got := st.System["essential"]; got.Packets != 20 {
		t.Errorf("essential = %+v, want 20", got)
	}
	if got := st.System["wan-guard-core"]; got.Packets != 12 {
		t.Errorf("wan-guard-core = %+v, want 12", got)
	}
	if got := st.System["wan-private:wan1"]; got.Packets != 8 {
		t.Errorf("wan-private:wan1 = %+v, want 8", got)
	}
	if got := st.System["guest-iso:lan"]; got.Packets != 4 {
		t.Errorf("guest-iso:lan = %+v, want 4", got)
	}
	if got := st.System["policy:lan"]; got.Packets != 900 {
		t.Errorf("policy:lan = %+v, want 900", got)
	}
	if got := st.System["default-drop:wan1"]; got.Packets != 75 {
		t.Errorf("default-drop:wan1 = %+v, want 75", got)
	}
	if got := st.Rules["r-telnet"]; got.Packets != 5 || got.Bytes != 300 {
		t.Errorf("rule r-telnet = %+v, want 5/300 (v4+v6 summed)", got)
	}
	if got := st.Forwards["pf-nas"]; got.Packets != 50 || got.Bytes != 40000 {
		t.Errorf("forward pf-nas = %+v, want 50/40000", got)
	}

	ev := NewEvents()
	ev.Add(LevelInfo, "test event")
	ev.Clear()
	if len(ev.List(10)) != 0 {
		t.Errorf("events not cleared: %+v", ev.List(10))
	}

	a, _ := newDry(t)
	logs := a.FirewallLog(20)
	if len(logs) == 0 {
		t.Fatal("expected dry firewall log entries before clear")
	}
	if logs[0].Action != "block" {
		t.Errorf("expected log action block, got %q", logs[0].Action)
	}
	a.ClearFirewallLog()
	if got := a.FirewallLog(20); len(got) != 0 {
		t.Errorf("expected 0 firewall log entries after clear, got %d", len(got))
	}
}

// A LAN whose addresses come from another server through a relay keeps its
// old fixed addresses in the settings, but they are not what its devices
// have: the device list goes by what is seen on the network.
func TestDevicesIgnoreLeasesOfRelayedLAN(t *testing.T) {
	cfg := config.Default([]string{"eth0", "eth1"})
	l := &cfg.LANs[0]
	l.DHCP.StaticLeases = []config.StaticLease{{MAC: "42:ea:c4:87:7c:fc", IP: "192.168.1.10", Name: "nas"}}
	neigh := `[{"dst":"192.168.1.77","dev":"` + l.IfName() + `","lladdr":"42:ea:c4:87:7c:fc","confirmed":2,"state":["REACHABLE"]}]`
	sys := neighSys{&Dry{Root: t.TempDir()}, neigh, ""}
	if d := Devices(sys, cfg); len(d) != 1 || !d[0].Static || d[0].Hostname != "nas" {
		t.Fatalf("served LAN: %+v", d)
	}
	l.DHCP.Mode, l.DHCP.Relay = config.DHCPRelay, []string{"10.0.0.5"}
	d := Devices(sys, cfg)
	if len(d) != 1 || d[0].Static || d[0].Hostname == "nas" || d[0].IP != "192.168.1.77" {
		t.Fatalf("relayed LAN: %+v", d)
	}
}
