package gen

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gatenova/internal/config"
)

// A relaying LAN hands out nothing itself: its requests go to each server
// with the LAN's address as the relay address, and only while this node
// serves DHCP at all (the MASTER of a High Availability pair).
func TestDnsmasqRelay(t *testing.T) {
	c := loadFull(t)
	conf := RenderDnsmasq(c, true)[0].Content
	for _, want := range []string{"dhcp-relay=10.40.0.1,192.168.1.5\n", "dhcp-relay=10.40.0.1,172.16.0.5\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(conf, "set:cams") || strings.Contains(conf, "tag:cams") {
		t.Error("a relaying LAN got a range or options of its own")
	}
	if standby := RenderDnsmasq(c, false)[0].Content; strings.Contains(standby, "dhcp-relay") {
		t.Error("the standby node relays too: every request would reach the server twice")
	}
	// Switched off, the servers are kept in the settings but not used.
	c.FindLAN("cams").DHCP.Enabled = false
	if conf := RenderDnsmasq(c, true)[0].Content; strings.Contains(conf, "dhcp-relay") {
		t.Error("relay switched off still relays")
	}
}

// Options go to dnsmasq typed, so it cannot read a value as something else.
func TestDnsmasqOptions(t *testing.T) {
	for _, tc := range []struct {
		o    config.DHCPOption
		want string
	}{
		{config.DHCPOption{Code: 42, Type: "ip", Value: "192.168.1.10, 192.168.1.11"}, "42,192.168.1.10,192.168.1.11"},
		{config.DHCPOption{Code: 119, Type: "domains", Value: "Home.Arpa corp.example.com"}, "119,home.arpa,corp.example.com"},
		{config.DHCPOption{Code: 66, Type: "text", Value: "10.0.0.5"}, `66,"10.0.0.5"`}, // text, not an address
		{config.DHCPOption{Code: 224, Type: "text", Value: "a, b"}, `224,"a, b"`},
		{config.DHCPOption{Code: 43, Type: "hex", Value: "01 04 C0 A8 01 0A"}, "43,01:04:c0:a8:01:0a"},
		{config.DHCPOption{Code: 46, Type: "hex", Value: "0a"}, "46,10b"}, // a lone 0a would be text
	} {
		if got := dhcpOptionArg(tc.o); got != tc.want {
			t.Errorf("%+v: %s, want %s", tc.o, got, tc.want)
		}
	}
	conf := RenderDnsmasq(loadFull(t), true)[0].Content
	if !strings.Contains(conf, "dhcp-option=tag:lan,42,192.168.1.10\n") {
		t.Error("LAN options not rendered")
	}
}

// Whatever passes validation, dnsmasq starts with: an address option given
// text, for one, would stop it, and DNS with it. Runs where dnsmasq is
// installed.
func TestDnsmasqAcceptsEveryValidOption(t *testing.T) {
	bin, err := exec.LookPath("dnsmasq")
	if err != nil {
		t.Skip("dnsmasq not installed")
	}
	samples := map[string]string{"ip": "192.0.2.1, 192.0.2.2", "text": "text, with 1.2.3.4", "hex": "01:02:ff", "domains": "lan, example.com"}
	var lines []string
	checked := 0
	for code := 1; code <= 254; code++ {
		for _, typ := range []string{"ip", "text", "hex", "domains"} {
			c := config.Default([]string{"eth0", "eth1"})
			c.LANs[0].DHCP.Options = []config.DHCPOption{{Code: code, Type: typ, Value: samples[typ]}}
			if c.Validate() != nil {
				continue
			}
			checked++
			lines = append(lines, "dhcp-option=tag:lan,"+dhcpOptionArg(c.LANs[0].DHCP.Options[0]))
			if typ == "hex" {
				lines = append(lines, "dhcp-option=tag:lan,"+dhcpOptionArg(config.DHCPOption{Code: code, Type: typ, Value: "07"}))
			}
		}
	}
	if checked < 400 {
		t.Fatalf("only %d valid combinations", checked)
	}
	f := filepath.Join(t.TempDir(), "options.conf")
	if err := os.WriteFile(f, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "--test", "-C", f).CombinedOutput(); err != nil {
		t.Fatalf("dnsmasq refuses: %s", out)
	}
}
