package gen

import (
	"net/netip"
	"testing"
)

func TestRuleMatchPrecedence(t *testing.T) {
	c := loadFull(t)

	// 1. WAN guard blocks spoofed LAN source before port forwards.
	res, err := TestRuleMatch(c, MatchRequest{
		Interface: "wan1", Protocol: "tcp", Source: "192.168.1.50", Destination: "203.0.113.10", DestPort: 8443,
	})
	if err != nil || res.Verdict != "block" || res.MatchedBy != "WAN guard: spoofed source" {
		t.Fatalf("spoofed WAN match = %+v, %v", res, err)
	}

	// 2. Valid public source hits port forward on WAN.
	res, err = TestRuleMatch(c, MatchRequest{
		Interface: "wan1", Protocol: "tcp", Source: "198.51.100.7", Destination: "203.0.113.10", DestPort: 8443,
	})
	if err != nil || res.Verdict != "pass" || res.RuleID != "pf-nas" {
		t.Fatalf("port forward match = %+v, %v", res, err)
	}

	// 3. Unmatched public WAN probe hits default deny.
	res, err = TestRuleMatch(c, MatchRequest{
		Interface: "wan1", Protocol: "tcp", Source: "198.51.100.7", Destination: "203.0.113.10", DestPort: 22,
	})
	if err != nil || res.Verdict != "block" || res.MatchedBy != "Default deny" {
		t.Fatalf("default deny match = %+v, %v", res, err)
	}

	// 4. IoT user rule blocks access to LAN.
	res, err = TestRuleMatch(c, MatchRequest{
		Interface: "iot", Protocol: "tcp", Source: "10.20.0.50", Destination: "192.168.1.10", DestPort: 445,
	})
	if err != nil || res.Verdict != "block" || res.RuleID != "iot-no-lan" {
		t.Fatalf("iot rule match = %+v, %v", res, err)
	}

	// 5. Guest network allows internet but blocks LAN.
	res, err = TestRuleMatch(c, MatchRequest{
		Interface: "guest", Protocol: "tcp", Source: "10.30.0.50", Destination: "1.1.1.1", DestPort: 443,
	})
	if err != nil || res.Verdict != "pass" || res.MatchedBy != "Internet-only network policy" {
		t.Fatalf("guest internet match = %+v, %v", res, err)
	}
	res, err = TestRuleMatch(c, MatchRequest{
		Interface: "guest", Protocol: "tcp", Source: "10.30.0.50", Destination: "192.168.1.10", DestPort: 80,
	})
	if err != nil || res.Verdict != "block" || res.MatchedBy != "Default deny" {
		t.Fatalf("guest to LAN match = %+v, %v", res, err)
	}

	// 6. Trusted LAN anti-lockout reaches router HTTPS.
	res, err = TestRuleMatch(c, MatchRequest{
		Interface: "lan", Protocol: "tcp", Source: "192.168.1.100", Destination: "192.168.1.1", DestPort: 443,
	})
	if err != nil || res.Verdict != "pass" || res.MatchedBy != "Anti-lockout" {
		t.Fatalf("anti-lockout match = %+v, %v", res, err)
	}
}

// TestRuleMatchWithLiveState covers what only runtime state can tell: dynamic WAN
// addresses, the WAN's own network, IPv6 LAN prefixes and threat feeds.
// Each case once gave the opposite verdict of the compiled ruleset.
func TestRuleMatchWithLiveState(t *testing.T) {
	c := wgFull(t)
	live := &MatchLive{
		SelfAddrs: []netip.Addr{netip.MustParseAddr("198.51.100.20"), netip.MustParseAddr("2001:db8:4a1:1::1")},
		WANNets:   []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24")},
		LANNets6: map[string][]netip.Prefix{
			"lan":   {netip.MustParsePrefix("2001:db8:4a1:1::/64")},
			"guest": {netip.MustParsePrefix("2001:db8:4a1:30::/64")},
		},
		Threat: func(a netip.Addr) bool { return a == netip.MustParseAddr("203.0.113.66") },
		CountryIn: func(a netip.Addr) string {
			if a == netip.MustParseAddr("198.51.100.77") {
				return "Registered in a blocked country."
			}
			return ""
		},
		CountryOut: func(a netip.Addr) string {
			if a == netip.MustParseAddr("198.51.100.77") {
				return "Registered in a blocked country."
			}
			return ""
		},
	}
	for _, tc := range []struct {
		name    string
		req     MatchRequest
		verdict string
		by      string
	}{
		{"WireGuard on a DHCP WAN", MatchRequest{Interface: "wan2", Protocol: "udp", Source: "8.8.8.8", Destination: "198.51.100.20", DestPort: 51820}, "pass", "WireGuard"},
		{"web UI on a DHCP WAN", MatchRequest{Interface: "wan2", Protocol: "tcp", Source: "8.8.8.8", Destination: "198.51.100.20", DestPort: 443}, "block", "Management port protected"},
		{"private source from the WAN's own network", MatchRequest{Interface: "wan2", Protocol: "tcp", Source: "192.168.0.5", Destination: "198.51.100.20", DestPort: 8080}, "block", "Default deny"},
		{"other private source on the WAN", MatchRequest{Interface: "wan2", Protocol: "tcp", Source: "172.16.9.9", Destination: "198.51.100.20", DestPort: 8080}, "block", "WAN guard: private network"},
		{"guest IPv6 to the trusted LAN", MatchRequest{Interface: "guest", Protocol: "tcp", Source: "2001:db8:4a1:30::10", Destination: "2001:db8:4a1:1::10", DestPort: 22}, "block", "Default deny"},
		{"guest IPv6 to the internet", MatchRequest{Interface: "guest", Protocol: "tcp", Source: "2001:db8:4a1:30::10", Destination: "2606:4700::1111", DestPort: 443}, "pass", "Internet-only network policy"},
		{"trusted IPv6 to guest", MatchRequest{Interface: "lan", Protocol: "tcp", Source: "2001:db8:4a1:1::10", Destination: "2001:db8:4a1:30::10", DestPort: 22}, "pass", "lan-any"},
		{"LAN to a threat feed address", MatchRequest{Interface: "lan", Protocol: "tcp", Source: "192.168.1.50", Destination: "203.0.113.66", DestPort: 443}, "block", "Threat feed"},
		{"threat feed source on the WAN", MatchRequest{Interface: "wan2", Protocol: "udp", Source: "203.0.113.66", Destination: "198.51.100.20", DestPort: 51820}, "block", "Threat feed"},
		{"blocked country on the WAN", MatchRequest{Interface: "wan2", Protocol: "udp", Source: "198.51.100.77", Destination: "198.51.100.20", DestPort: 51820}, "block", "Country blocking"},
		{"LAN to a blocked country", MatchRequest{Interface: "lan", Protocol: "tcp", Source: "192.168.1.50", Destination: "198.51.100.77", DestPort: 443}, "block", "Country blocking"},
	} {
		res, err := TestRuleMatchLive(c, live, tc.req)
		if err != nil || res.Verdict != tc.verdict || (res.MatchedBy != tc.by && res.RuleID != tc.by) {
			t.Errorf("%s: got %+v, %v; want %s by %s", tc.name, res, err, tc.verdict, tc.by)
		}
	}
}
