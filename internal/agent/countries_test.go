package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/countries"
	"gatenova/internal/gen"
)

var (
	snapDate   = time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)
	onlineDate = time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
)

func testSnapshot() *countries.Lists {
	return &countries.Lists{
		Version: "4.2.1", Date: snapDate,
		Codes: []string{"DE", "KP", "RU"},
		V4: map[string][]string{
			"DE": {"5.1.0.0/16", "31.0.0.0/16"},
			"KP": {"175.45.176.0/22"},
			// Never taken from a list: private and too-broad blocks.
			"RU": {"5.3.0.0/16", "10.0.0.0/8", "0.0.0.0/2", "not-a-block"},
		},
		V6: map[string][]string{"DE": {"2a00:1000::/26"}, "RU": {"2a00:1fa0::/29", "fe80::/10"}},
	}
}

// Each chosen country comes from whichever copy is newer, the one built
// into GateNova or the last one downloaded; unsafe blocks are left out.
func TestSelectCountries(t *testing.T) {
	sel := selectCountries(testSnapshot(), nil, []string{"DE", "RU", "XX"})
	if sel.Online || sel.Version != "4.2.1" || strings.Join(sel.Missing, ",") != "XX" {
		t.Fatalf("selection %+v", sel)
	}
	if strings.Join(sel.V4["RU"], ",") != "5.3.0.0/16" || strings.Join(sel.V6["RU"], ",") != "2a00:1fa0::/29" {
		t.Errorf("unsafe blocks kept: %v %v", sel.V4["RU"], sel.V6["RU"])
	}
	if n4, n6 := sel.count(); n4 != 3 || n6 != 2 {
		t.Errorf("count %d %d", n4, n6)
	}
	// A newer download wins for the countries it has; the oldest copy in
	// use is the one reported.
	online := &countries.Lists{Version: "4.2.2", Date: onlineDate, V4: map[string][]string{"RU": {"5.3.0.0/16", "5.8.0.0/16"}}, V6: map[string][]string{}}
	sel = selectCountries(testSnapshot(), online, []string{"DE", "RU"})
	if strings.Join(sel.V4["RU"], ",") != "5.3.0.0/16,5.8.0.0/16" || len(sel.V6["RU"]) != 0 || sel.Version != "4.2.1" {
		t.Errorf("mixed selection %+v", sel)
	}
	sel = selectCountries(testSnapshot(), online, []string{"RU"})
	if !sel.Online || sel.Version != "4.2.2" || !sel.Date.Equal(onlineDate) {
		t.Errorf("online selection %+v", sel)
	}
	// An older download (GateNova was updated since) is not used.
	online.Date = snapDate.Add(-time.Hour)
	if sel = selectCountries(testSnapshot(), online, []string{"RU"}); sel.Online || len(sel.V6["RU"]) != 1 {
		t.Errorf("older download used: %+v", sel)
	}
}

// ipnova serves a copy of IPNova's data branch.
type ipnova struct {
	mu    sync.Mutex
	files map[string]string
	gets  []string
}

func newIPNova(date time.Time, lists map[string]string) *ipnova {
	meta := map[string][2]int{}
	n := &ipnova{files: map[string]string{}}
	for path, body := range lists {
		n.files[path] = body
		cc := strings.TrimSuffix(filepath.Base(path), ".txt")
		c := meta[cc]
		if strings.Contains(path, "ipv4") {
			c[0] = len(countries.ParseList(strings.NewReader(body)))
		} else {
			c[1] = len(countries.ParseList(strings.NewReader(body)))
		}
		meta[cc] = c
	}
	var mb strings.Builder
	fmt.Fprintf(&mb, `{"version":"4.2.2","generated_at":%q,"countries":{`, date.Format(time.RFC3339))
	first := true
	for cc, c := range meta {
		if !first {
			mb.WriteString(",")
		}
		first = false
		fmt.Fprintf(&mb, `%q:{"ipv4_cidrs":%d,"ipv6_cidrs":%d}`, cc, c[0], c[1])
	}
	mb.WriteString("}}")
	n.files["meta.json"] = mb.String()
	n.sign()
	return n
}

// testIPNovaKey signs the test copies; TestMain makes it the trusted key.
func testIPNovaKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte("gatenova test key, not for use!!"))
}

// sign writes SHA256SUMS and IPNova's signature of it, as IPNova does.
func (n *ipnova) sign() {
	var sums strings.Builder
	for path, body := range n.files {
		if path != "SHA256SUMS" && path != countries.SigName {
			s := sha256.Sum256([]byte(body))
			fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(s[:]), path)
		}
	}
	n.files["SHA256SUMS"] = sums.String()
	n.files[countries.SigName] = base64.StdEncoding.EncodeToString(ed25519.Sign(testIPNovaKey(), []byte(sums.String()))) + "\n"
}

// resum rewrites SHA256SUMS without signing it, as a copy that was
// tampered with would.
func (n *ipnova) resum() {
	sig := n.files[countries.SigName]
	n.sign()
	n.files[countries.SigName] = sig
}

func (n *ipnova) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	defer n.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/data/")
	n.gets = append(n.gets, path)
	body, ok := n.files[path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write([]byte(body))
}

func TestFetchCountries(t *testing.T) {
	src := newIPNova(onlineDate, map[string]string{
		"country/ipv4/RU.txt": "5.3.0.0/16\n5.8.0.0/16\n",
		"country/ipv6/RU.txt": "2a00:1fa0::/29\n",
		"country/ipv4/DE.txt": "5.1.0.0/16\n31.0.0.0/16\n",
	})
	srv := httptest.NewTLSServer(src)
	defer srv.Close()
	base := srv.URL + "/data/"
	ctx := context.Background()

	have := selectCountries(testSnapshot(), nil, []string{"RU", "DE"})
	l, err := fetchCountries(ctx, srv.Client(), base, "GateNova/test", []string{"DE", "RU"}, have)
	if err != nil || l == nil {
		t.Fatalf("fetch: %v %v", l, err)
	}
	if l.Version != "4.2.2" || !l.Date.Equal(onlineDate) || len(l.V4["RU"]) != 2 || len(l.V6["RU"]) != 1 || len(l.V4["DE"]) != 2 {
		t.Fatalf("fetched %+v", l)
	}

	// Nothing newer than what is in use: only the two small files.
	src.gets = nil
	have = selectCountries(testSnapshot(), l, []string{"RU", "DE"})
	if l, err := fetchCountries(ctx, srv.Client(), base, "GateNova/test", []string{"DE", "RU"}, have); l != nil || err != nil {
		t.Errorf("up to date, but fetched %v %v", l, err)
	}
	if strings.Join(src.gets, ",") != "SHA256SUMS,SHA256SUMS.sig,meta.json" {
		t.Errorf("fetched %v", src.gets)
	}

	have = selectCountries(testSnapshot(), nil, []string{"RU", "DE"})
	// A copy that changed a list and its checksum, but cannot sign.
	good := src.files["country/ipv4/RU.txt"]
	src.files["country/ipv4/RU.txt"] = "5.3.0.0/16\n5.9.0.0/16\n"
	src.resum()
	if _, err := fetchCountries(ctx, srv.Client(), base, "", []string{"RU"}, have); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Errorf("unsigned change: %v", err)
	}
	// No signature at all.
	src.files["country/ipv4/RU.txt"] = good
	src.sign()
	delete(src.files, countries.SigName)
	if _, err := fetchCountries(ctx, srv.Client(), base, "", []string{"RU"}, have); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("no signature: %v", err)
	}
	src.sign()
	// A list that does not match its checksum (a mirror caught mid-update).
	src.files["country/ipv4/RU.txt"] = "5.3.0.0/16\n5.9.0.0/16\n"
	if _, err := fetchCountries(ctx, srv.Client(), base, "", []string{"RU"}, have); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("mismatch: %v", err)
	}
	// Lists that still take regions from IPNova's BGP-refined lists.
	saved := src.files["meta.json"]
	src.files["meta.json"] = strings.Replace(saved, `"countries":`, `"build":{"apac_ipv4_from_ipnova":["CN"]},"countries":`, 1)
	src.sign()
	if _, err := fetchCountries(ctx, srv.Client(), base, "", []string{"RU"}, have); err == nil || !strings.Contains(err.Error(), "registry") {
		t.Errorf("mixed lists: %v", err)
	}
	src.files["meta.json"] = saved
	src.sign()
	// A list that shrank to less than half: kept out.
	src.files["country/ipv4/RU.txt"] = "5.3.0.0/16\n"
	src.files["country/ipv4/KP.txt"] = "175.45.176.0/22\n"
	src.files["meta.json"] = strings.Replace(src.files["meta.json"], `"RU":{"ipv4_cidrs":2`, `"RU":{"ipv4_cidrs":1`, 1)
	src.sign()
	var many []string
	for i := range 40 {
		many = append(many, fmt.Sprintf("5.%d.0.0/16", i))
	}
	big := &countrySelection{Date: snapDate, V4: map[string][]string{"RU": many}, V6: map[string][]string{}, from: map[string]time.Time{"RU": snapDate}}
	if _, err := fetchCountries(ctx, srv.Client(), base, "", []string{"RU"}, big); err == nil || !strings.Contains(err.Error(), "shrank") {
		t.Errorf("shrunk list: %v", err)
	}
}

// liveDry is a dry system that says it is live, so the agent reads and
// loads the country lists; commands are only logged.
type liveDry struct{ *Dry }

func (liveDry) DryRun() bool { return false }

func writeSnapshot(t *testing.T, root string, l *countries.Lists) {
	t.Helper()
	var b bytes.Buffer
	if err := l.Write(&b); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, countries.SnapshotPath)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The chosen countries' lists go into the kernel sets in one nft run that
// first empties them, and the rule match lookup sees them too.
func TestLoadCountrySets(t *testing.T) {
	d := &Dry{Root: t.TempDir()}
	writeSnapshot(t, d.Root, testSnapshot())
	a := New(liveDry{d}, "test")
	cfg := config.Default([]string{"eth0", "eth1"})
	cfg.Firewall.Countries = config.Countries{Enabled: true, Mode: config.CountryBlock, Codes: []string{"KP", "RU"}, Outbound: true}

	a.loadCountrySets(cfg)
	st := a.countryInfo(cfg)
	if st.IPv4 != 2 || st.IPv6 != 1 || st.Version != "4.2.1" || st.Error != "" || strings.Join(st.Available, ",") != "DE,KP,RU" {
		t.Fatalf("status %+v", st)
	}
	var script string
	for _, l := range d.Log {
		if strings.HasPrefix(l, "nft -f -") {
			script = l
		}
	}
	if script == "" {
		t.Fatalf("no nft run in %v", d.Log)
	}

	in, out := countryChecks(selectCountries(testSnapshot(), nil, cfg.Firewall.Countries.Codes), cfg.Firewall.Countries)
	if why := in(netip.MustParseAddr("5.3.1.1")); !strings.Contains(why, "RU") {
		t.Errorf("RU source: %q", why)
	}
	if in(netip.MustParseAddr("5.1.1.1")) != "" || out(netip.MustParseAddr("8.8.8.8")) != "" {
		t.Error("other countries blocked")
	}
	if out(netip.MustParseAddr("175.45.176.9")) == "" {
		t.Error("the way out to KP not blocked")
	}
	// Allowing only Germany: private sources and German ones get in.
	allow := config.Countries{Enabled: true, Mode: config.CountryAllow, Codes: []string{"DE"}}
	in, out = countryChecks(selectCountries(testSnapshot(), nil, allow.Codes), allow)
	if in(netip.MustParseAddr("5.1.1.1")) != "" || in(netip.MustParseAddr("192.168.0.9")) != "" || in(netip.MustParseAddr("fe80::1")) != "" {
		t.Error("allowed sources blocked")
	}
	if in(netip.MustParseAddr("5.3.1.1")) == "" || out(netip.MustParseAddr("5.3.1.1")) != "" {
		t.Error("allow-only mode: others must be kept out, and nothing blocked on the way out")
	}
}

func TestCountryScript(t *testing.T) {
	s := setScript("country_v4", "country_v6", []string{"5.3.0.0/16"}, []string{"2a00:1fa0::/29"})
	want := "flush set inet gatenova country_v4\nflush set inet gatenova country_v6\n" +
		"add element inet gatenova country_v4 { 5.3.0.0/16 }\nadd element inet gatenova country_v6 { 2a00:1fa0::/29 }\n"
	if s != want {
		t.Errorf("script:\n%s", s)
	}
}

// Asked for, the log says where public addresses are registered, from the
// built-in lists; the lists are read once.
func TestFirewallLogCountries(t *testing.T) {
	d := &Dry{Root: t.TempDir()}
	l := &countries.Lists{Version: "4.3.0", Date: time.Now(), Codes: []string{"NL", "US"},
		V4: map[string][]string{"NL": {"89.248.160.0/20"}, "US": {"162.142.124.0/23"}}, V6: map[string][]string{}}
	var buf bytes.Buffer
	if err := l.Write(&buf); err != nil {
		t.Fatal(err)
	}
	_ = d.WriteFile(countries.SnapshotPath, buf.Bytes(), 0o644)
	a := New(liveDry{d}, "test")
	entries := []LogEntry{
		{Src: "89.248.165.50", Dst: "198.51.100.7"},
		{Src: "192.168.1.20", Dst: "162.142.125.10"},
		{Src: "fe80::1", Dst: "ff02::1"},
	}
	a.markCountries(entries)
	if entries[0].SrcCC != "NL" || entries[0].DstCC != "" || entries[1].SrcCC != "" || entries[1].DstCC != "US" || entries[2].SrcCC != "" {
		t.Fatalf("%+v", entries)
	}
	_ = d.Remove(countries.SnapshotPath)
	e := []LogEntry{{Src: "162.142.125.10"}}
	a.markCountries(e)
	if e[0].SrcCC != "US" {
		t.Error("the lists were read again, not kept")
	}
}

// The country page says when nothing is let in from the internet: what it
// blocks coming in would be dropped anyway.
func TestCountryStatusSaysWhatIsLetIn(t *testing.T) {
	for _, dry := range []bool{false, true} {
		d := &Dry{Root: t.TempDir()}
		var a *Agent
		if dry {
			a = New(d, "test")
		} else {
			a = New(liveDry{d}, "test")
		}
		cfg := config.Default([]string{"eth0", "eth1"})
		a.running = cfg
		if got := a.CountryStatus().Inbound; got == nil || len(got) != 0 {
			t.Errorf("dry=%v: a new install lets in %v", dry, got)
		}
		cfg.WireGuard.Enabled = true
		if got := a.CountryStatus().Inbound; !reflect.DeepEqual(got, []string{"wireguard"}) {
			t.Errorf("dry=%v: with WireGuard on: %v", dry, got)
		}
	}
}

// The Internet Exposure page and the country page agree on what is open: a
// port forward or pass rule on a WAN that is off writes no firewall rule,
// so it is listed on neither.
func TestExposureAgreesWithInboundAllowed(t *testing.T) {
	a := New(liveDry{&Dry{Root: t.TempDir()}}, "test")
	cfg := config.Default([]string{"eth0", "eth1", "eth2"})
	cfg.WANs = append(cfg.WANs, config.WAN{ID: "wan2", Name: "Spare", Device: "eth2", Type: config.WANDHCP, Enabled: false})
	cfg.PortForwards = []config.PortForward{{ID: "nas", Name: "NAS", Enabled: true, WAN: "wan2", Protocol: "tcp", ExternalPort: "8443", InternalIP: "192.168.1.10"}}
	cfg.Firewall.Rules = append(cfg.Firewall.Rules, config.Rule{ID: "ssh", Interface: "wan2", Enabled: true, Action: config.ActPass, Protocol: "tcp", Source: "any", Destination: "self", DestPort: "2222"})
	a.running = cfg
	ex := a.Exposure()
	if len(ex.Forwards) != 0 || len(ex.WANRules) != 0 {
		t.Errorf("listed on a WAN that is off: %+v %+v", ex.Forwards, ex.WANRules)
	}
	if got := gen.InboundAllowed(cfg); len(got) != 0 {
		t.Errorf("InboundAllowed = %v", got)
	}
	cfg.WANs[len(cfg.WANs)-1].Enabled = true
	ex = a.Exposure()
	if len(ex.Forwards) != 1 || len(ex.WANRules) != 1 {
		t.Errorf("with the WAN on: %+v %+v", ex.Forwards, ex.WANRules)
	}
	if got := gen.InboundAllowed(cfg); !reflect.DeepEqual(got, []string{"port_forwards", "wan_rules"}) {
		t.Errorf("with the WAN on: InboundAllowed = %v", got)
	}
}
