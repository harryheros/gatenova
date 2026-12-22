package agent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

// The built-in lists are ShieldNova's, each from a CDN first and GitHub
// second, and never from HaGeZi through jsDelivr, which refuses that
// repository as too large.
func TestBuiltinBlocklistsAreShieldNova(t *testing.T) {
	for _, key := range []string{"malware", "ads"} {
		srcs := builtinBlocklists[key]
		if len(srcs) == 0 {
			t.Fatalf("no %s lists", key)
		}
		for _, mirrors := range srcs {
			if len(mirrors) != 2 || !strings.Contains(mirrors[0], "cdn.jsdelivr.net/gh/harryheros/shieldnova") ||
				!strings.Contains(mirrors[1], "raw.githubusercontent.com/harryheros/shieldnova") {
				t.Errorf("%s: %v", key, mirrors)
			}
		}
	}
	if s := strings.Join(blocklistSources(config.DNSFilter{Malware: true, Ads: true})[0], " "); strings.Contains(s, "hagezi") {
		t.Errorf("HaGeZi still built in: %s", s)
	}
}

// A list is taken from its first copy that answers; when none does, the
// copy it had last time keeps protecting.
func TestBlocklistMirrorAndLastCopy(t *testing.T) {
	var mu sync.Mutex
	serve := map[string]string{"/b": "! ShieldNova\n||bad.example^\n||worse.example^\n"}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		body, ok := serve[r.URL.Path]
		mu.Unlock()
		if !ok {
			http.Error(w, "Package size exceeded the configured limit", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	saved, savedRT := builtinBlocklists, blocklistTransport
	builtinBlocklists = map[string][][]string{"malware": {{srv.URL + "/a", srv.URL + "/b"}}}
	blocklistTransport = srv.Client().Transport
	defer func() { builtinBlocklists, blocklistTransport = saved, savedRT }()

	d := &Dry{Root: t.TempDir()}
	a := New(liveDry{d}, "test")
	cfg := config.Default([]string{"eth0", "eth1"})
	cfg.DNS.Filter = config.DNSFilter{Enabled: true, Malware: true, CustomLists: []string{}, BlockedDomains: []string{}, AllowedDomains: []string{}}
	a.running = cfg

	info, err := a.RefreshBlocklists()
	if err != nil || info.Rules != 2 {
		t.Fatalf("first refresh: %+v %v", info, err)
	}
	mu.Lock()
	delete(serve, "/b")
	mu.Unlock()
	info, err = a.RefreshBlocklists()
	if err != nil || info.Rules != 2 || !strings.Contains(info.Error, "using the last copy") {
		t.Fatalf("with no copy answering: %+v %v", info, err)
	}
	b, _ := d.ReadFile(gen.DNSBlocklistPath)
	if !strings.Contains(string(b), "worse.example") {
		t.Errorf("the last copy was not kept:\n%s", b)
	}

	// A list that is turned off leaves the kept copies.
	builtinBlocklists["malware"] = nil
	cfg.DNS.Filter.CustomLists = []string{srv.URL + "/c"}
	_, _ = a.RefreshBlocklists()
	if c, _ := d.ReadFile(blocklistCachePath); strings.Contains(string(c), "worse.example") {
		t.Errorf("a removed list is still kept: %s", c)
	}
}
