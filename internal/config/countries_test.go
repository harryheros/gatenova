package config

import (
	"encoding/json"
	"strings"
	"testing"
)

// Country codes are kept as two capital letters, once each and in order,
// and an empty mode means blocking the listed countries.
func TestCountriesNormalize(t *testing.T) {
	c := Default([]string{"eth0", "eth1"})
	c.Firewall.Countries = Countries{Enabled: true, Codes: []string{" ru", "CN", "ru", "", "kp"}, Mirror: " https://mirror.example.com/ipnova "}
	c.Normalize()
	cb := c.Firewall.Countries
	if strings.Join(cb.Codes, ",") != "CN,KP,RU" || cb.Mode != CountryBlock || cb.Mirror != "https://mirror.example.com/ipnova/" {
		t.Fatalf("normalized to %+v", cb)
	}
	if errs := fieldErrors(t, c); len(errs) != 0 {
		t.Fatalf("valid settings refused: %v", errs)
	}
}

func TestCountriesValidate(t *testing.T) {
	for _, tc := range []struct {
		name string
		cb   Countries
		path string
	}{
		{"three letters", Countries{Enabled: true, Codes: []string{"USA"}}, "firewall.countries.codes[0]"},
		{"digit", Countries{Enabled: true, Codes: []string{"U1"}}, "firewall.countries.codes[0]"},
		{"none chosen", Countries{Enabled: true, Codes: []string{}}, "firewall.countries.codes"},
		{"unknown mode", Countries{Enabled: true, Mode: "deny", Codes: []string{"RU"}}, "firewall.countries.mode"},
		{"plain http mirror", Countries{Enabled: true, Codes: []string{"RU"}, Mirror: "http://mirror.example.com/"}, "firewall.countries.mirror"},
		{"private mirror", Countries{Enabled: true, Codes: []string{"RU"}, Mirror: "https://192.168.1.5/"}, "firewall.countries.mirror"},
	} {
		c := Default([]string{"eth0", "eth1"})
		c.Firewall.Countries = tc.cb
		c.Normalize()
		if errs := fieldErrors(t, c); errs[tc.path] == "" {
			t.Errorf("%s: no error at %s (got %v)", tc.name, tc.path, errs)
		}
	}
	// Turned off, nothing is checked: the page can keep a half-made list.
	c := Default([]string{"eth0", "eth1"})
	c.Firewall.Countries = Countries{Codes: []string{}}
	c.Normalize()
	if errs := fieldErrors(t, c); len(errs) != 0 {
		t.Errorf("turned-off country blocking refused: %v", errs)
	}
}

// Settings saved before country blocking existed load with it off, and the
// change shows in the list of changes before applying.
func TestCountriesOldSettingsAndDiff(t *testing.T) {
	b, _ := json.Marshal(Default([]string{"eth0", "eth1"}))
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	delete(m["firewall"].(map[string]any), "countries")
	b, _ = json.Marshal(m)
	old, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if old.Firewall.Countries.Enabled || old.Firewall.Countries.Codes == nil || old.Firewall.Countries.Mode != CountryBlock {
		t.Fatalf("old settings read as %+v", old.Firewall.Countries)
	}
	next := old.Clone()
	next.Firewall.Countries = Countries{Enabled: true, Mode: CountryBlock, Codes: []string{"RU"}}
	found := false
	for _, ch := range Diff(old, next) {
		found = found || ch.Section == "firewall_countries"
	}
	if !found {
		t.Errorf("country blocking change not listed: %+v", Diff(old, next))
	}
}
