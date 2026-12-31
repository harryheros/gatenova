package gen

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gatenova/internal/config"
)

func loadFull(t *testing.T) *config.Config {
	t.Helper()
	c, err := config.Load("testdata/full.json")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDefaultRenders(t *testing.T) {
	c := config.Default([]string{"enp1s0", "enp2s0", "enp3s0"})
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	if out.Sysctl["net.netfilter.nf_conntrack_acct"] != "1" {
		t.Error("per-device usage needs conntrack byte counters")
	}
	nft := out.Components["nft"][0].Content
	for _, want := range []string{
		`set lan_ifs {`, `elements = { "br-lan" }`, `oifname @wan_ifs meta nfproto ipv4 masquerade`,
		`flowtable ft {`, `devices = { "enp1s0", "enp2s0", "enp3s0" }`,
		`iifname @mgmt_ifs tcp dport { 80, 443 } counter accept comment "anti-lockout"`,
		"devices = { \"enp1s0\", \"enp2s0\", \"enp3s0\" }\n\t\tcounter\n\t}",
		"chain rules_lan {\n\t\tcounter accept comment \"policy:trusted:lan\"\n\t}",
		`limit rate 20/second burst 40 packets log prefix "gn:default-drop " level info`,
		`counter drop comment "default-drop:wan1"`,
		"tcp flags & (fin|syn|rst|ack) != syn counter drop comment \"default-drop:wan1\"\n\t\tmeta pkttype != { broadcast, multicast } limit rate",
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("default ruleset missing %q", want)
		}
	}
	// Mid-stream pickup stays on: without conntrack sync, a High
	// Availability takeover and a connection idle past the established
	// timeout depend on it. Late packets are kept out of the log instead.
	if v, ok := out.Sysctl["net.netfilter.nf_conntrack_tcp_loose"]; ok {
		t.Errorf("nf_conntrack_tcp_loose = %s: open connections would not survive a takeover", v)
	}
}

// Each network role ends its rule chain with the matching policy, after
// the user's own rules.
func TestRolePolicies(t *testing.T) {
	out, err := Render(loadFull(t))
	if err != nil {
		t.Fatal(err)
	}
	nft := out.Components["nft"][0].Content
	chain := func(id string) string {
		i := strings.Index(nft, "chain rules_"+id+" {")
		if i < 0 {
			t.Fatalf("no chain rules_%s", id)
		}
		return nft[i : i+strings.Index(nft[i:], "\n\t}")]
	}
	lan := chain("lan")
	if !strings.Contains(lan, `oifname "vl-guest" counter drop comment "policy:guest-isolated:lan"`) ||
		!strings.HasSuffix(lan, `counter accept comment "policy:trusted:lan"`) {
		t.Errorf("trusted chain:\n%s", lan)
	}
	if strings.Index(lan, `comment "rule:lan-any"`) > strings.Index(lan, "policy:") {
		t.Error("user rules must come before the role policy")
	}
	for _, id := range []string{"iot", "guest"} {
		c := chain(id)
		if !strings.Contains(c, `oifname @wan_ifs counter accept comment "policy:internet-only:`+id+`"`) ||
			!strings.HasSuffix(c, `counter drop comment "default-drop:`+id+`"`) {
			t.Errorf("%s chain:\n%s", id, c)
		}
	}
	if c := chain("cams"); strings.Contains(c, "policy:") || !strings.HasSuffix(c, `counter drop comment "default-drop:cams"`) {
		t.Errorf("custom chain:\n%s", c)
	}
	if !strings.Contains(nft, `elements = { "br-lan", "eth5", "vl-guest", "vl-cams" }`) {
		t.Error("VLAN interfaces missing from lan_ifs")
	}

	nd := map[string]string{}
	for _, f := range out.Components["networkd"] {
		nd[filepath.Base(f.Path)] = f.Content
	}
	if s := nd["10-gn-vl-guest.netdev"]; !strings.Contains(s, "Name=vl-guest\nKind=vlan") || !strings.Contains(s, "Id=30") {
		t.Errorf("guest netdev:\n%s", s)
	}
	// eth3 is in the br-lan bridge, so the VLAN rides on the bridge.
	if s := nd["30-gn-br-lan.network"]; !strings.Contains(s, "VLAN=vl-guest") {
		t.Errorf("bridge does not carry the guest VLAN:\n%s", s)
	}
	if s := nd["30-gn-eth5.network"]; !strings.Contains(s, "VLAN=vl-cams") {
		t.Errorf("eth5 does not carry the cameras VLAN:\n%s", s)
	}
	if s := nd["30-gn-vl-guest.network"]; !strings.Contains(s, "Address=10.30.0.1/24") {
		t.Errorf("guest network:\n%s", s)
	}
}

// A port with only tagged networks gets a carrier unit without addresses.
func TestTrunkOnlyPort(t *testing.T) {
	c := config.Default([]string{"enp1s0", "enp2s0", "enp3s0"})
	c.LANs[0].Devices = []string{"enp2s0"}
	c.LANs = append(c.LANs, config.LAN{ID: "iot", Name: "IoT", Role: config.RoleIoT, VLAN: 20, Parent: "enp3s0",
		Address: "10.20.0.1/24", DHCP: config.DHCP{Enabled: true, Start: "10.20.0.100", End: "10.20.0.200"}})
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	var trunk string
	for _, f := range out.Components["networkd"] {
		if filepath.Base(f.Path) == "10-gn-enp3s0.network" {
			trunk = f.Content
		}
	}
	for _, want := range []string{"Name=enp3s0", "VLAN=vl-iot", "LinkLocalAddressing=no"} {
		if !strings.Contains(trunk, want) {
			t.Errorf("trunk unit missing %q:\n%s", want, trunk)
		}
	}
	if strings.Contains(trunk, "Address=") {
		t.Errorf("trunk port must not get an address:\n%s", trunk)
	}
	if nft := out.Components["nft"][0].Content; !strings.Contains(nft, `devices = { "enp1s0", "enp2s0", "enp3s0" }`) {
		t.Error("trunk port missing from the flowtable")
	}
}

func TestFullRendersAndWritesGolden(t *testing.T) {
	c := loadFull(t)
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join("testdata", "out")
	_ = os.RemoveAll(dir)
	for _, name := range out.ComponentNames() {
		for _, f := range out.Components[name] {
			p := filepath.Join(dir, f.Path)
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, []byte(f.Content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(out.QoS) != 1 || out.QoS[0].IfName != "ppp-wan1" || out.QoS[0].IFB != "ifb-wan1" {
		t.Errorf("qos plan = %+v", out.QoS)
	}
	ppp := out.Components["ppp:wan1"][0].Content
	for _, want := range []string{"nic-eth0.201", `password "p@ss word#1"`, "ifname ppp-wan1", "+ipv6", "nodefaultroute"} {
		if !strings.Contains(ppp, want) {
			t.Errorf("ppp options missing %q", want)
		}
	}
	nft := out.Components["nft"][0].Content
	for _, want := range []string{
		`elements = { 0-59 : 0x1, 60-79 : 0x2, 80-99 : 0x3 }`,
		`oifname "ppp-wan1" tcp flags syn / syn,rst tcp option maxseg size set rt mtu`,
		`iifname @wan_ifs meta nfproto ipv4 tcp dport 8443 dnat ip to 192.168.1.10:443`,
		`iifname "eth1" meta nfproto ipv4 udp dport 27015-27030 dnat ip to 192.168.1.30`,
		`fib daddr type local tcp dport 8443 dnat ip to 192.168.1.10:443 comment "reflection:pf-nas"`,
		`meta nfproto ipv4 ip saddr 10.20.0.0/24 ip daddr 192.168.1.0/24 log prefix "gn:iot-no-lan " level info counter drop`,
		`meta nfproto ipv6 iifname "eth5" oifname "br-lan"`,
		`th dport @p_web counter accept`,
		`devices = { "eth0", "eth1", "eth2", "eth3", "eth4", "eth5" }`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	if strings.Contains(nft, "admins-v6") {
		t.Error("disabled rule was rendered")
	}
	nd := strings.Join(fileContents(out.Components["networkd"]), "\n")
	for _, want := range []string{"RouteTable=102", "Table=103", "UplinkInterface=ppp-wan1", "Kind=vlan", "Id=201", "Kind=bridge"} {
		if !strings.Contains(nd, want) {
			t.Errorf("networkd missing %q", want)
		}
	}
}

// TestNftKernelAccepts loads the generated ruleset into a throwaway network
// namespace with matching dummy interfaces. Requires root, nft and ip.
// nftIn loads file with nft in netns ns. The image has no netbase, so the
// ruleset must not need /etc/protocols or /etc/services: they are hidden.
func nftIn(ns, file string) *exec.Cmd {
	return exec.Command("unshare", "-m", "sh", "-c",
		`for f in /etc/protocols /etc/services; do [ -e $f ] && mount --bind /dev/null $f; done; exec "$@"`,
		"sh", "ip", "netns", "exec", ns, "nft", "-f", file)
}

func TestNftKernelAccepts(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, tool := range []string{"nft", "ip"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	for _, variant := range []struct {
		offload bool
		load    func(*testing.T) *config.Config
	}{{true, loadFull}, {false, loadFull}, {true, wgFull}, {true, extrasFull}, {false, extrasFull}, {true, allFeatures}, {false, allFeatures}, {true, iptvFull}, {false, iptvFull}} {
		offload := variant.offload
		c := variant.load(t)
		c.System.FlowOffload = offload
		out, err := Render(c)
		if err != nil {
			t.Fatal(err)
		}
		ns := fmt.Sprintf("gntest%d", os.Getpid())
		run(t, "ip", "netns", "add", ns)
		defer exec.Command("ip", "netns", "del", ns).Run()
		for i, d := range []string{"eth0", "eth1", "eth2", "eth3", "eth4", "eth5", "eth6"} {
			run(t, "ip", "-n", ns, "link", "add", d, "type", "veth", "peer", "name", fmt.Sprintf("peer%d", i))
		}
		f := filepath.Join(t.TempDir(), "ruleset.nft")
		os.WriteFile(f, []byte(out.Components["nft"][0].Content), 0o600)
		cmd := nftIn(ns, f)
		b, err := cmd.CombinedOutput()
		if err != nil {
			msg := string(b)
			if offload && strings.Contains(msg, "flowtable") && strings.Contains(msg, "No such file") {
				t.Logf("kernel lacks flowtable support; skipping offload variant")
				exec.Command("ip", "netns", "del", ns).Run()
				continue
			}
			t.Fatalf("nft rejected ruleset (offload=%v): %v\n%s", offload, err, msg)
		}
		if up := out.Components["upnp"]; len(up) == 2 {
			uf := filepath.Join(t.TempDir(), "upnp.nft")
			os.WriteFile(uf, []byte(up[1].Content), 0o600)
			for range 2 { // replaces itself too
				if b, err := nftIn(ns, uf).CombinedOutput(); err != nil {
					t.Fatalf("upnp table rejected: %v\n%s", err, b)
				}
			}
		}
		// Loading twice must work: the file replaces itself atomically.
		if b, err := nftIn(ns, f).CombinedOutput(); err != nil {
			t.Fatalf("reload failed: %v\n%s", err, b)
		}
		exec.Command("ip", "netns", "del", ns).Run()
	}
}

func TestBalanceElements(t *testing.T) {
	c := loadFull(t)
	if got := BalanceElements(c, map[string]bool{"wan1": true, "wan2": true, "wan3": true}); got != "0-59 : 0x1, 60-79 : 0x2, 80-99 : 0x3" {
		t.Errorf("balance = %q", got)
	}
	if got := BalanceElements(c, map[string]bool{"wan2": true}); got != "0-99 : 0x2" {
		t.Errorf("one healthy = %q", got)
	}
	if got := BalanceElements(c, map[string]bool{}); !strings.HasPrefix(got, "0-59 : 0x1") {
		t.Errorf("none healthy should keep all lines, got %q", got)
	}
	c.MultiWAN.Mode = config.MWFailover
	if got := BalanceElements(c, map[string]bool{"wan1": false, "wan2": true, "wan3": true}); got != "0-99 : 0x2" {
		t.Errorf("failover = %q", got)
	}
}

func TestValidationCatchesProblems(t *testing.T) {
	c := loadFull(t)
	c.WANs[1].Device = "eth0"                        // NIC used twice
	c.LANs[1].Address = "192.168.1.5/24"             // overlaps LAN
	c.WANs[0].PPPoE.Password = "x\"\nplugin evil.so" // option injection
	c.Firewall.Rules[0].ID = `x" ; drop`             // nft injection
	c.PortForwards[0].InternalIP = "8.8.8.8"         // not on a LAN
	err := c.Validate()
	var ve *config.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected validation error, got %v", err)
	}
	paths := map[string]bool{}
	for _, e := range ve.Errors {
		paths[e.Path] = true
	}
	for _, p := range []string{"wans[1].device", "lans[1].address", "wans[0].pppoe.password", "firewall.rules[0].id", "port_forwards[0].internal_ip"} {
		if !paths[p] {
			t.Errorf("missing error for %s (got %v)", p, ve.Errors)
		}
	}
}

func TestDiff(t *testing.T) {
	a := loadFull(t)
	b := a.Clone()
	b.PortForwards = b.PortForwards[:1]
	b.Firewall.Rules[0], b.Firewall.Rules[1] = b.Firewall.Rules[1], b.Firewall.Rules[0]
	b.DNS.Servers = []string{"9.9.9.9"}
	ch := config.Diff(a, b)
	var texts []string
	for _, x := range ch {
		texts = append(texts, x.Text)
	}
	got := strings.Join(texts, "|")
	for _, want := range []string{"DNS settings", `Deleted port forward "Game server"`, "Reordered firewall rules"} {
		if !strings.Contains(got, want) {
			t.Errorf("diff %q missing %q", got, want)
		}
	}
	if !config.NeedsConfirm(ch) {
		t.Error("rule reorder should need confirmation")
	}
	if config.NeedsConfirm(config.Diff(a, func() *config.Config { x := a.Clone(); x.DNS.Servers = []string{"9.9.9.9"}; return x }())) {
		t.Error("DNS-only change should not need confirmation")
	}
}

func run(t *testing.T, args ...string) {
	t.Helper()
	if b, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, b)
	}
}

func fileContents(fs []File) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Content)
	}
	return out
}

func TestForwardValidation(t *testing.T) {
	c := loadFull(t)
	dup := c.PortForwards[0]
	dup.ID, dup.Name, dup.InternalIP = "pf-dup", "Dup", "192.168.1.11"
	c.PortForwards = append(c.PortForwards, dup)
	self := c.PortForwards[0]
	self.ID, self.Name, self.ExternalPort, self.InternalIP = "pf-self", "Self", "9999", "192.168.1.1"
	c.PortForwards = append(c.PortForwards, self)
	c.LANs[0].DHCP.StaticLeases = append(c.LANs[0].DHCP.StaticLeases, config.StaticLease{MAC: "aa-bb-cc-00-11-99", IP: "192.168.1.10"})
	var ve *config.ValidationError
	if !errors.As(c.Validate(), &ve) {
		t.Fatal("expected errors")
	}
	got := map[string]bool{}
	for _, e := range ve.Errors {
		got[e.Path] = true
	}
	for _, p := range []string{"port_forwards[2].external_port", "port_forwards[3].internal_ip", "lans[0].dhcp.static_leases[1].ip"} {
		if !got[p] {
			t.Errorf("missing error for %s: %v", p, ve.Errors)
		}
	}
}

func TestStaticLeaseMACNormalised(t *testing.T) {
	c := loadFull(t)
	c.LANs[0].DHCP.StaticLeases[0].MAC = "AA-BB-CC-00-11-22"
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Components["dnsmasq"][0].Content, "dhcp-host=aa:bb:cc:00:11:22,192.168.1.10,nas") {
		t.Error("MAC not normalised for dnsmasq")
	}
}

func TestPolicyBasedRouting(t *testing.T) {
	c := loadFull(t)
	c.PolicyRoutes = []config.PolicyRoute{
		{ID: "pr-iot", Name: "IoT via WAN 2", Enabled: true, Source: "iot-net", Destination: "any", Protocol: "any", WAN: "wan2", Fallback: config.PolicyFallbackDefault},
		{ID: "pr-kill", Name: "Web kill switch", Enabled: true, Source: "192.168.1.50", Destination: "203.0.113.0/24", Protocol: "tcp", DestPort: "443", WAN: "wan3", Fallback: config.PolicyFallbackDrop},
		{ID: "pr-off", Name: "Disabled", Enabled: false, Source: "any", Destination: "any", Protocol: "any", WAN: "wan1", Fallback: config.PolicyFallbackDefault},
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	nft := RenderNft(c, &NftState{HealthyWANs: map[string]bool{"wan1": true, "wan2": false, "wan3": true}})
	for _, want := range []string{
		"map wan_up {",
		"elements = { 0x1 : 0x1, 0x101 : 0x101, 0x2 : 0x0, 0x102 : 0x0, 0x3 : 0x3, 0x103 : 0x103 }",
		"jump policy_routes",
		"ct mark == 0 meta nfproto ipv4 ip daddr != @lan_nets4 fib daddr type != local ct mark set numgen random mod 100 map @wan_pick",
		"chain policy_routes {",
		`ip saddr 10.20.0.0/24 meta mark set 0x2 ct mark set meta mark map @wan_up ct mark != 0 return comment "pbr:pr-iot"`,
		`ip saddr 192.168.1.50 ip daddr 203.0.113.0/24 meta l4proto tcp th dport 443 meta mark set 0x103 ct mark set meta mark map @wan_up ct mark != 0 return comment "pbr:pr-kill"`,
		`ip saddr 192.168.1.50 ip daddr 203.0.113.0/24 meta l4proto tcp th dport 443 counter drop comment "pbr:pr-kill:drop"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("PBR ruleset missing %q", want)
		}
	}
	if strings.Contains(nft, "pbr:pr-off") {
		t.Error("disabled policy route was rendered")
	}
	if strings.Contains(nft, "pbr:pr-iot:drop") {
		t.Error("failover policy route should not emit drop rule")
	}
}

func TestDNSFilterRendersProxyWithPlainUpstream(t *testing.T) {
	c := config.Default([]string{"eth0", "eth1"})
	c.DNS.Filter = config.DNSFilter{
		Enabled:        true,
		Malware:        true,
		BlockedDomains: []string{"bad.example.com"},
		AllowedDomains: []string{"ok.example.com"},
	}
	c.Normalize()
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Components["dnsmasq"][0].Content, "port=0\n") || strings.Contains(out.Components["dnsmasq"][0].Content, "server=") {
		t.Error("dnsmasq should run pure DHCP (port=0) when DNS filter is enabled")
	}
	toml := out.Components["dns"][0].Content
	for _, want := range []string{`primary = ["udp://127.0.0.53:53"]`, `[filter]`, `enabled = true`, `all = true`, `"bad.example.com"`, `"ok.example.com"`} {
		if !strings.Contains(toml, want) {
			t.Errorf("dnsnova config missing %q:\n%s", want, toml)
		}
	}
}

// allFeatures turns on everything that adds to the ruleset: WireGuard with
// a gateway policy route, threat feeds with allowlists, a quarantined
// device, and High Availability.
// iptvFull: the full config with IPTV on WAN 2's port (eth1), the set-top
// box on eth6.
func iptvFull(t *testing.T) *config.Config {
	t.Helper()
	c := loadFull(t)
	c.IPTV = config.IPTV{Enabled: true, WAN: "wan2", VLAN: 600, Port: "eth6"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func allFeatures(t *testing.T) *config.Config {
	t.Helper()
	c := wgFull(t)
	c.Firewall.ThreatFeeds = config.ThreatFeeds{Enabled: true, Malware: true, Scanners: true,
		AllowedIPs: []string{"203.0.113.7", "198.51.100.0/24", "2001:db8::/32"}}
	c.Firewall.Quarantined = []string{"aa:bb:cc:dd:ee:ff"}
	c.Firewall.Countries = config.Countries{Enabled: true, Mode: config.CountryBlock, Codes: []string{"KP", "RU"}, Outbound: true}
	c.HA = config.HA{Enabled: true, Role: config.HARolePrimary, SyncInterface: "lan", PeerAddress: "192.168.1.2",
		SharedSecret: "0123456789abcdef0123", Preempt: true,
		VirtualIPs: []config.HAVirtualIP{{Interface: "lan", Address: "192.168.1.254/24"}}}
	c.PolicyRoutes = append(c.PolicyRoutes, config.PolicyRoute{ID: "via-wg", Name: "Via WireGuard", Enabled: true,
		Source: "192.168.1.50", Destination: "any", Protocol: "any", WAN: config.WGID, Fallback: "drop"})
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}
