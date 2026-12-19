package gen

import (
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
	if err != nil || res.Verdict != "pass" || res.MatchedBy != "Internet-only zone policy" {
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
