package countries

import (
	"net/netip"
	"testing"
)

// An address is looked up in the lists it was registered in; addresses
// that are not public, and IPNova's canaries, have no country.
func TestIndexLookup(t *testing.T) {
	x := NewIndex(&Lists{
		V4: map[string][]string{
			"NL": {"89.248.160.0/20", "94.102.48.0/20"},
			"US": {"162.142.124.0/23"},
			"ZZ": {"203.0.113.0/24"}, // a canary
		},
		V6: map[string][]string{
			"DE": {"2a01:4f8::/29"},
			"JP": {"2001:200::/32", "2400:4050:1:2::/64"},
		},
	})
	for addr, want := range map[string]string{
		"89.248.165.50":        "NL",
		"89.248.175.255":       "NL",
		"89.248.176.0":         "",
		"94.102.61.7":          "NL",
		"162.142.125.10":       "US",
		"162.142.126.1":        "",
		"203.0.113.9":          "",
		"10.0.0.1":             "",
		"192.168.1.1":          "",
		"127.0.0.1":            "",
		"2a01:4f8:c0c:1::1":    "DE",
		"2a01:500::1":          "",
		"2001:200:dff::1":      "JP",
		"2400:4050:1:2::9":     "JP",
		"2400:4050:1:3::9":     "",
		"fe80::1":              "",
		"2001:db8::1":          "",
		"::ffff:89.248.165.50": "NL",
	} {
		if got := x.Lookup(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
	}
	if (*Index)(nil).Lookup(netip.MustParseAddr("89.248.165.50")) != "" {
		t.Error("no index, no country")
	}
	if n := x.Len(); n != 6 {
		t.Errorf("%d ranges, want 6 (the canary left out)", n)
	}
}
