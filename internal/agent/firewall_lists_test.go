package agent

import (
	"errors"
	"strings"
	"testing"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

func TestFirewallListsTogether(t *testing.T) {
	a, d := newDry(t)
	writeSnapshot(t, d.Root, testSnapshot())
	a.running.Firewall.Countries = config.Countries{Enabled: true, Mode: config.CountryBlock, Codes: []string{"RU"}}
	a.running.Firewall.ThreatFeeds.Enabled = true
	for path, data := range map[string]string{threatV4StorePath: "8.8.8.8\n", threatV6StorePath: "2606:4700::/32\n"} {
		if err := d.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, run := range []func() error{a.Boot, func() error { return a.Reapply("admin") }} {
		if err := run(); err != nil {
			t.Fatal(err)
		}
		b, err := d.ReadFile(gen.NftPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"delete table inet gatenova", "add element inet gatenova country_v4 { 5.3.0.0/16", "add element inet gatenova country_v6 { 2a00:1fa0::/29", "add element inet gatenova threat_v4 { 8.8.8.8", "add element inet gatenova threat_v6 { 2606:4700::/32"} {
			if !strings.Contains(string(b), want) {
				t.Errorf("missing %q in table transaction", want)
			}
		}
	}
}

func TestFirewallListUpgrade(t *testing.T) {
	for _, tc := range []struct {
		name, v4, v6, want string
		warn               bool
	}{
		{"no sources", "\n", "\n", "", false},
		{"missing v6", "8.8.8.8\n", "-", "8.8.8.8", true},
		{"missing v4", "-", "2606:4700::/32\n", "2606:4700::/32", true},
		{"bad line", "8.8.8.8\nnot-an-address\n9.9.9.9\n", "\n", "8.8.8.8, 9.9.9.9", true},
		{"only XK", "", "", "set country_v4", false},
		{"missing country", "\n", "\n", "5.3.0.0/16", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, d := newDry(t)
			c := a.running.Clone()
			c.Firewall.ThreatFeeds = config.ThreatFeeds{Enabled: true}
			if tc.name == "missing country" || tc.name == "only XK" {
				writeSnapshot(t, d.Root, testSnapshot())
				c.Firewall.Countries = config.Countries{Enabled: true, Mode: config.CountryBlock, Codes: []string{"RU", "XK"}}
				if tc.name == "only XK" {
					c.Firewall.Countries.Codes = []string{"XK"}
				}
			}
			for path, data := range map[string]string{threatV4StorePath: tc.v4, threatV6StorePath: tc.v6} {
				if data != "-" {
					if err := d.WriteFile(path, []byte(data), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := a.store.saveConfig(RunningPath, c); err != nil {
				t.Fatal(err)
			}
			if err := a.Load(); err != nil {
				t.Fatal(err)
			}
			if err := a.Boot(); err != nil {
				t.Fatal(err)
			}
			if err := a.Reapply("admin"); err != nil {
				t.Fatal(err)
			}
			b, err := d.ReadFile(gen.NftPath)
			if err != nil || !strings.Contains(string(b), tc.want) || strings.Contains(string(b), "not-an-address") {
				t.Fatalf("valid entries lost or invalid entries installed: %v", err)
			}
			if st := a.ThreatFeedStatus(); (st.Error != "") != tc.warn {
				t.Fatalf("cache warning %q", st.Error)
			}
			next := a.State().Running.Clone()
			next.DNS.Upstream, next.DNS.Servers = "custom", []string{"9.9.9.9"}
			if err := a.SetCandidate(next); err != nil {
				t.Fatal(err)
			}
			if _, err := a.Apply(); err != nil {
				t.Fatal(err)
			}
			if err := a.SetCandidate(withBlockRule(a.State().Running)); err != nil {
				t.Fatal(err)
			}
			if _, err := a.Apply(); err != nil {
				t.Fatal(err)
			}
			if err := a.Revert(); err != nil || a.State().Degraded != nil {
				t.Fatalf("rollback: %v", err)
			}
		})
	}
}

func TestFirewallMissingCountry(t *testing.T) {
	d := &Dry{Root: t.TempDir()}
	writeSnapshot(t, d.Root, testSnapshot())
	a := New(liveDry{d}, "test")
	c := config.Default([]string{"eth0", "eth1"})
	c.Firewall.Countries = config.Countries{Enabled: true, Mode: config.CountryBlock, Codes: []string{"RU", "XK"}}
	if err := a.installFirewall(c, "", true); err != nil {
		t.Fatal(err)
	}
	if info := a.countryInfo(c); strings.Join(info.Missing, ",") != "XK" || info.IPv4 != 1 || info.IPv6 != 1 {
		t.Fatalf("country status: %+v", info)
	}
}

type listProbe struct {
	*Dry
	rejectLists, rejectBase bool
	expanded, base          int
}

func (s *listProbe) Run(name string, args ...string) (string, error) {
	if name == "nft" && len(args) > 0 && args[len(args)-1] == gen.NftPath {
		b, err := s.ReadFile(gen.NftPath)
		if err != nil {
			return "", err
		}
		if strings.Contains(string(b), "add element inet gatenova country_v4") {
			s.expanded++
			if s.rejectLists {
				return "", errors.New("list rejected")
			}
		} else {
			s.base++
			if s.rejectBase {
				return "", errors.New("base rejected")
			}
		}
	}
	return s.Dry.Run(name, args...)
}

func TestFirewallListFallback(t *testing.T) {
	a, d := newDry(t)
	writeSnapshot(t, d.Root, testSnapshot())
	sys := &listProbe{Dry: d, rejectLists: true}
	a.sys = sys
	a.running.Firewall.Countries = config.Countries{Enabled: true, Mode: config.CountryBlock, Codes: []string{"RU"}}
	a.running.Firewall.ThreatFeeds.Enabled = true
	if err := d.WriteFile(threatV4StorePath, []byte("8.8.8.8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteFile(threatV6StorePath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	a.events.Clear()
	if err := a.Boot(); err != nil {
		t.Fatal(err)
	}
	if err := a.Reapply("admin"); err != nil {
		t.Fatal(err)
	}
	if a.State().Degraded != nil || !strings.Contains(a.CountryStatus().Error, "list rejected") || a.country.ipv4 != 0 || !strings.Contains(a.ThreatFeedStatus().Error, "list rejected") {
		t.Fatal("fallback status")
	}
	if b, err := d.ReadFile(gen.NftPath); err != nil || strings.Contains(string(b), "add element inet gatenova threat_v4") || !strings.Contains(string(b), "delete table inet gatenova") {
		t.Fatal("fallback file")
	}
	n := 0
	for _, e := range a.events.List(100) {
		if e.Level == LevelWarn || e.Level == LevelError {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("wanted one warning, got %v", a.events.List(100))
	}
	if err := a.SetCandidate(withBlockRule(a.State().Running)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	if err := a.Revert(); err != nil || a.State().Degraded != nil {
		t.Fatalf("fallback rollback: %v", err)
	}
	if sys.base != 4 || sys.expanded != 4 {
		t.Fatalf("expected one attempt and one fallback per reload, got %+v", sys)
	}
	n = 0
	for _, e := range a.events.List(100) {
		if strings.Contains(e.Text, "list rejected") {
			n++
		}
	}
	if n != 1 {
		t.Fatal("duplicate fallback warning during rollback")
	}
	sys.rejectLists = false
	sys.expanded = 0
	if err := a.Reapply("admin"); err != nil || sys.expanded != 1 || a.country.ipv4 != 1 || a.ThreatFeedStatus().Error != "" {
		t.Fatalf("recovery: %v, expanded %d", err, sys.expanded)
	}
	sys.rejectLists, sys.rejectBase = true, true
	if err := a.Boot(); err == nil || !strings.Contains(err.Error(), "base rejected") || a.State().Degraded == nil {
		t.Fatalf("expected lockdown: %v", err)
	}
}

func TestThreatEmptyPublication(t *testing.T) {
	a, _ := newDry(t)
	a.running.Firewall.ThreatFeeds = config.ThreatFeeds{Enabled: true}
	if err := a.publishThreatSets(nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
}
