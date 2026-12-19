package agent

import (
	"strings"
	"testing"
)

func TestParseThreatIPsFiltersUnsafeRanges(t *testing.T) {
	raw := strings.Join([]string{
		"; Spamhaus DROP list sample",
		"# comment line",
		"198.51.100.0/24 ; SBL12345",
		"203.0.113.42",
		"203.0.113.42/32 # duplicate single IP",
		"2001:db8:bad::/48",
		"2001:db8:bad::1",
		// Unsafe ranges that must be rejected:
		"0.0.0.0/0",
		"0.0.0.0/1",
		"10.0.0.0/8",
		"10.1.2.3",
		"192.168.1.0/24",
		"172.16.5.5",
		"100.64.0.1",
		"127.0.0.1",
		"169.254.1.1",
		"224.0.0.1",
		"::1",
		"fc00::1",
		"fe80::1",
		"ff02::1",
		"not-an-ip",
	}, "\n")

	v4 := map[string]struct{}{}
	v6 := map[string]struct{}{}
	ParseThreatIPs(strings.NewReader(raw), v4, v6, 1000)

	if len(v4) != 2 {
		t.Fatalf("expected 2 safe IPv4 entries, got %d: %v", len(v4), v4)
	}
	if _, ok := v4["198.51.100.0/24"]; !ok {
		t.Errorf("missing 198.51.100.0/24 in %v", v4)
	}
	if _, ok := v4["203.0.113.42"]; !ok {
		t.Errorf("missing 203.0.113.42 in %v", v4)
	}
	if len(v6) != 2 {
		t.Fatalf("expected 2 safe IPv6 entries, got %d: %v", len(v6), v6)
	}
	if _, ok := v6["2001:db8:bad::/48"]; !ok {
		t.Errorf("missing 2001:db8:bad::/48 in %v", v6)
	}
	if _, ok := v6["2001:db8:bad::1"]; !ok {
		t.Errorf("missing 2001:db8:bad::1 in %v", v6)
	}
}

func TestBuildThreatNftScript(t *testing.T) {
	script := buildThreatNftScript([]string{"198.51.100.0/24", "203.0.113.42"}, []string{"2001:db8::/48"})
	for _, want := range []string{
		"flush set inet gatenova threat_v4",
		"flush set inet gatenova threat_v6",
		"add element inet gatenova threat_v4 { 198.51.100.0/24, 203.0.113.42 }",
		"add element inet gatenova threat_v6 { 2001:db8::/48 }",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q:\n%s", want, script)
		}
	}
}
