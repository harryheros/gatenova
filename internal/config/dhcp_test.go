package config

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// A LAN relays to servers elsewhere: never to itself, to GateNova, or to
// a server its devices reach directly.
func TestDHCPRelayValidation(t *testing.T) {
	for _, tc := range []struct {
		relay []string
		path  string // where the error is, "" when valid
		want  string
	}{
		{[]string{"10.30.0.5"}, "", ""},
		{[]string{"10.30.0.5", "172.16.0.5"}, "", ""},
		{nil, "lans[0].dhcp.relay", "Enter the DHCP server"},
		{[]string{"dhcp.example"}, "lans[0].dhcp.relay", "not an IPv4"},
		{[]string{"2001:db8::5"}, "lans[0].dhcp.relay", "not an IPv4"},
		{[]string{"127.0.0.1"}, "lans[0].dhcp.relay", "cannot be a DHCP server"},
		{[]string{"255.255.255.255"}, "lans[0].dhcp.relay", "cannot be a DHCP server"},
		{[]string{"192.168.1.5"}, "lans[0].dhcp.relay", "on this network"},
		{[]string{"192.168.1.1"}, "lans[0].dhcp.relay", "GateNova itself"},
		{[]string{"10.30.0.1"}, "lans[0].dhcp.relay", "GateNova itself"},
		{[]string{"10.30.0.5", "10.30.0.5"}, "lans[0].dhcp.relay", "twice"},
		{[]string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"}, "lans[0].dhcp.relay", "At most 4"},
	} {
		c := twoLAN()
		c.LANs[0].DHCP.Mode, c.LANs[0].DHCP.Relay = DHCPRelay, tc.relay
		// A relaying LAN's range is not GateNova's to check.
		c.LANs[0].DHCP.Start, c.LANs[0].DHCP.End = "", ""
		errs := fieldErrors(t, c)
		if tc.path == "" {
			if len(errs) > 0 {
				t.Errorf("%v: %v", tc.relay, errs)
			}
			continue
		}
		if !strings.Contains(errs[tc.path], tc.want) {
			t.Errorf("%v: errors %v, want %q at %s", tc.relay, errs, tc.want, tc.path)
		}
	}
	c := twoLAN()
	c.LANs[0].DHCP.Mode = "proxy"
	if errs := fieldErrors(t, c); !strings.Contains(errs["lans[0].dhcp.mode"], "Unknown") {
		t.Errorf("unknown mode: %v", errs)
	}
	// Off, the relay servers are kept but not checked.
	c = twoLAN()
	c.LANs[0].DHCP.Enabled, c.LANs[0].DHCP.Mode, c.LANs[0].DHCP.Relay = false, DHCPRelay, nil
	if errs := fieldErrors(t, c); len(errs) > 0 {
		t.Errorf("relay switched off: %v", errs)
	}
	if d := (DHCP{Enabled: true, Mode: DHCPRelay}); d.Serves() || !d.Relays() {
		t.Error("relay mode serves")
	}
	if d := (DHCP{Enabled: true}); !d.Serves() || d.Relays() {
		t.Error("server mode relays")
	}
}

func TestDHCPOptionValidation(t *testing.T) {
	for _, tc := range []struct {
		opt  DHCPOption
		path string // field of the option with the error, "" when valid
		want string
	}{
		{DHCPOption{42, "ip", "192.168.1.10, 192.168.1.11"}, "", ""},
		{DHCPOption{119, "domains", "lan corp.example.com"}, "", ""},
		{DHCPOption{66, "text", "tftp.lan"}, "", ""},
		{DHCPOption{252, "text", "http://wpad.lan/wpad.dat"}, "", ""},
		{DHCPOption{43, "hex", "01:04:C0:A8:01:0A"}, "", ""},
		{DHCPOption{46, "hex", "08"}, "", ""},
		{DHCPOption{224, "text", "anything, with commas"}, "", ""},
		{DHCPOption{224, "hex", "0102 03"}, "", ""},
		{DHCPOption{3, "ip", "192.168.1.1"}, "code", "GateNova sets option 3"},
		{DHCPOption{6, "ip", "1.1.1.1"}, "code", "GateNova sets option 6"},
		{DHCPOption{53, "hex", "01"}, "code", "part of how DHCP works"},
		{DHCPOption{0, "text", "x"}, "code", "part of how DHCP works"},
		{DHCPOption{255, "text", "x"}, "code", "part of how DHCP works"},
		{DHCPOption{42, "text", "pool.ntp.org"}, "type", "takes IPv4 addresses"},
		{DHCPOption{44, "hex", "01:02"}, "type", "takes IPv4 addresses"},
		{DHCPOption{66, "ip", "192.168.1.5"}, "type", "takes text"},
		{DHCPOption{224, "domains", "lan"}, "type", "Only option 119"},
		{DHCPOption{224, "number", "5"}, "value", "Unknown option type"},
		{DHCPOption{42, "ip", "192.168.1.300"}, "value", "not an IPv4"},
		{DHCPOption{42, "ip", "2001:db8::1"}, "value", "not an IPv4"},
		{DHCPOption{42, "ip", " "}, "value", "Enter a value"},
		{DHCPOption{66, "text", `tftp"lan`}, "value", "without quotes"},
		{DHCPOption{66, "text", "a\nb"}, "value", "without quotes"},
		{DHCPOption{66, "text", `a\b`}, "value", "without quotes"},
		{DHCPOption{66, "text", strings.Repeat("a", 256)}, "value", "255 characters"},
		{DHCPOption{43, "hex", "0g"}, "value", "hex bytes"},
		{DHCPOption{43, "hex", "012"}, "value", "hex bytes"},
		{DHCPOption{43, "hex", strings.Repeat("ab", 256)}, "value", "255 bytes"},
		{DHCPOption{119, "domains", "lan, -bad-"}, "value", "not a domain"},
		{DHCPOption{119, "domains", "a..b"}, "value", "not a domain"},
		{DHCPOption{119, "domains", strings.Repeat("abcdefghij.example.com ", 12)}, "value", "too long"},
	} {
		c := Default([]string{"eth0", "eth1"})
		c.LANs[0].DHCP.Options = []DHCPOption{tc.opt}
		errs := fieldErrors(t, c)
		if tc.path == "" {
			if len(errs) > 0 {
				t.Errorf("%+v: %v", tc.opt, errs)
			}
			continue
		}
		if got := errs["lans[0].dhcp.options[0]."+tc.path]; !strings.Contains(got, tc.want) {
			t.Errorf("%+v: errors %v, want %q at %s", tc.opt, errs, tc.want, tc.path)
		}
	}
	c := Default([]string{"eth0", "eth1"})
	c.LANs[0].DHCP.Options = []DHCPOption{{42, "ip", "192.168.1.10"}, {42, "ip", "192.168.1.11"}}
	if errs := fieldErrors(t, c); !strings.Contains(errs["lans[0].dhcp.options[1].code"], "twice") {
		t.Errorf("duplicate option: %v", errs)
	}
	c.LANs[0].DHCP.Options = make([]DHCPOption, MaxDHCPOptions+1)
	for i := range c.LANs[0].DHCP.Options {
		c.LANs[0].DHCP.Options[i] = DHCPOption{200 + i, "text", "x"}
	}
	if errs := fieldErrors(t, c); !strings.Contains(errs["lans[0].dhcp.options"], "At most 16") {
		t.Errorf("too many options: %v", errs)
	}
}

// A 1.2 configuration has no mode, relay or options and keeps serving;
// a new one without them writes nothing new.
func TestDHCPConfigCompatible(t *testing.T) {
	var d DHCP
	if err := json.Unmarshal([]byte(`{"enabled":true,"start":"192.168.1.20","end":"192.168.1.250","lease_hours":12,"static_leases":[],"dns":[]}`), &d); err != nil {
		t.Fatal(err)
	}
	if !d.Serves() {
		t.Fatal("a 1.2 LAN no longer serves DHCP")
	}
	b, _ := json.Marshal(d)
	for _, k := range []string{`"mode"`, `"relay"`, `"options"`} {
		if bytes.Contains(b, []byte(k)) {
			t.Errorf("%s written for a LAN without it: %s", k, b)
		}
	}
}

func TestHexBytes(t *testing.T) {
	for in, want := range map[string]string{"01:0a": "\x01\x0a", "01 0A": "\x01\x0a", "01-0a": "\x01\x0a", "010a": "\x01\x0a", " 08 ": "\x08"} {
		if b, ok := HexBytes(in); !ok || string(b) != want {
			t.Errorf("%q: %x %v", in, b, ok)
		}
	}
	for _, in := range []string{"", "1", "0x01", "zz", "01:2"} {
		if _, ok := HexBytes(in); ok {
			t.Errorf("%q read as hex", in)
		}
	}
}
