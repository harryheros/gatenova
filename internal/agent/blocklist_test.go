package agent

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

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

// Per-source list files written for DNSNova must share the combined
// maxTotalRules cap so multiple large lists cannot exceed 500,000 rules total.
func TestBlocklistCombinedCapAcrossSources(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/list1":
			_, _ = w.Write([]byte("a1.example\na2.example\na3.example\na4.example\n"))
		case "/list2":
			_, _ = w.Write([]byte("a4.example\nb1.example\nb2.example\nb3.example\n"))
		}
	}))
	defer srv.Close()

	savedCap, savedRT := blocklistMaxRules, blocklistTransport
	blocklistMaxRules = 5
	blocklistTransport = srv.Client().Transport
	defer func() { blocklistMaxRules, blocklistTransport = savedCap, savedRT }()

	d := &Dry{Root: t.TempDir()}
	a := New(liveDry{d}, "test")
	cfg := config.Default([]string{"eth0", "eth1"})
	cfg.DNS.Filter = config.DNSFilter{
		Enabled:     true,
		CustomLists: []string{srv.URL + "/list1", srv.URL + "/list2"},
	}
	a.running = cfg

	info, err := a.RefreshBlocklists()
	if err != nil {
		t.Fatalf("RefreshBlocklists failed: %v", err)
	}
	if info.Rules != 5 {
		t.Fatalf("expected combined rules capped at 5, got %d", info.Rules)
	}
	totalLines := 0
	for _, p := range a.existingBlocklistFiles(cfg) {
		b, err := d.ReadFile(p)
		if err != nil {
			t.Fatalf("read source file %s: %v", p, err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				totalLines++
			}
		}
	}
	if totalLines != 5 {
		t.Fatalf("per-source files combined exceeded cap: got %d lines across files, want 5", totalLines)
	}
}

type writeFailSys struct {
	liveDry
	mu         sync.Mutex
	failPaths  map[string]error
	failRemove map[string]error
}

func (w *writeFailSys) Remove(path string) error {
	w.mu.Lock()
	err := w.failRemove[path]
	w.mu.Unlock()
	if err != nil {
		return err
	}
	return w.liveDry.Remove(path)
}

func (w *writeFailSys) WriteFile(path string, data []byte, mode os.FileMode) error {
	w.mu.Lock()
	err := w.failPaths[path]
	w.mu.Unlock()
	if err != nil {
		return err
	}
	return w.liveDry.WriteFile(path, data, mode)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBlocklistPublishFailurePreservesWorkingListsAndSchedulesRetry(t *testing.T) {
	var mu sync.Mutex
	body1 := "old-a1.example\nold-a2.example\n"
	body2 := "old-b1.example\nold-b2.example\n"

	savedCap, savedRT, savedRetry := blocklistMaxRules, blocklistTransport, blocklistRetryDelay
	blocklistMaxRules = 5
	blocklistRetryDelay = 30 * time.Second
	blocklistTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		var body string
		switch r.URL.Path {
		case "/list1":
			body = body1
		case "/list2":
			body = body2
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	defer func() {
		blocklistMaxRules, blocklistTransport, blocklistRetryDelay = savedCap, savedRT, savedRetry
	}()

	d := &Dry{Root: t.TempDir()}
	ws := &writeFailSys{liveDry: liveDry{d}, failPaths: map[string]error{}}
	a := New(ws, "test")
	url1 := "https://lists.example/list1"
	url2 := "https://lists.example/list2"
	cfg := config.Default([]string{"eth0", "eth1"})
	cfg.DNS.Filter = config.DNSFilter{
		Enabled:     true,
		CustomLists: []string{url1, url2},
	}
	a.running = cfg

	// Initial publish succeeds cleanly with 4 rules across 2 sources.
	info, err := a.RefreshBlocklists()
	if err != nil || info.Rules != 4 {
		t.Fatalf("initial publish failed: %+v %v", info, err)
	}

	// Update remote lists to 5 new domains, but fail writing list2's source file.
	mu.Lock()
	body1 = "new-a1.example\nnew-a2.example\nnew-a3.example\n"
	body2 = "new-b1.example\nnew-b2.example\n"
	mu.Unlock()
	ws.mu.Lock()
	ws.failPaths[blocklistSourcePath(url2)] = errors.New("no space left on device")
	ws.mu.Unlock()

	info, err = a.RefreshBlocklists()
	if err == nil {
		t.Fatal("expected publish error when second source write fails")
	}
	if info.Rules != 4 {
		t.Fatalf("failed publish must keep last known working rule count 4, got %d", info.Rules)
	}
	if !strings.Contains(info.Error, "no space left on device") {
		t.Fatalf("expected publish error reported in filterInfo, got %q", info.Error)
	}

	// Both source files on disk must still hold the previous consistent working lists
	// (list1 rolled back, list2 untouched) so resolver contents stay consistent.
	got1, _ := d.ReadFile(blocklistSourcePath(url1))
	got2, _ := d.ReadFile(blocklistSourcePath(url2))
	if !strings.Contains(string(got1), "old-a1.example") || strings.Contains(string(got1), "new-a1.example") {
		t.Fatalf("list1 was not rolled back to previous working list:\n%s", got1)
	}
	if !strings.Contains(string(got2), "old-b1.example") {
		t.Fatalf("list2 working file was corrupted:\n%s", got2)
	}
	a.blocklists.mu.Lock()
	if a.blocklists.retryAt.IsZero() {
		t.Fatal("failed publish did not schedule a retry before next daily refresh")
	}
	a.blocklists.mu.Unlock()

	// Once write failure clears, retry publishes the new 5-rule set and clears retryAt.
	ws.mu.Lock()
	delete(ws.failPaths, blocklistSourcePath(url2))
	ws.mu.Unlock()

	info, err = a.RefreshBlocklists()
	if err != nil || info.Rules != 5 || info.Error != "" {
		t.Fatalf("recovery publish failed: %+v %v", info, err)
	}
	a.blocklists.mu.Lock()
	if !a.blocklists.retryAt.IsZero() {
		t.Fatalf("successful publish should clear retryAt, got %v", a.blocklists.retryAt)
	}
	a.blocklists.mu.Unlock()
}

func TestBlocklistCacheWriteFailureReportedAndSchedulesRetry(t *testing.T) {
	savedRT := blocklistTransport
	blocklistTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("bad.example\n")), Request: r}, nil
	})
	defer func() { blocklistTransport = savedRT }()

	d := &Dry{Root: t.TempDir()}
	ws := &writeFailSys{
		liveDry: liveDry{d},
		failPaths: map[string]error{
			blocklistCachePath: errors.New("read-only filesystem"),
			blocklistStorePath: errors.New("read-only filesystem"),
		},
	}
	a := New(ws, "test")
	cfg := config.Default([]string{"eth0", "eth1"})
	cfg.DNS.Filter = config.DNSFilter{
		Enabled:     true,
		CustomLists: []string{"https://lists.example/list"},
	}
	a.running = cfg

	info, err := a.RefreshBlocklists()
	if err != nil {
		t.Fatalf("runtime publish succeeded so RefreshBlocklists should not fail: %v", err)
	}
	if !strings.Contains(info.Error, "cache save") || !strings.Contains(info.Error, "persistent store save") {
		t.Fatalf("persistent write errors were discarded: %q", info.Error)
	}
	a.blocklists.mu.Lock()
	if a.blocklists.retryAt.IsZero() {
		t.Fatal("persistent write errors should schedule retry")
	}
	a.blocklists.mu.Unlock()
}

func TestSyncBlocklistOnBootFailurePreservesExistingFiles(t *testing.T) {
	d := &Dry{Root: t.TempDir()}
	ws := &writeFailSys{liveDry: liveDry{d}, failPaths: map[string]error{}}
	a := New(ws, "test")
	cfg := config.Default([]string{"eth0", "eth1"})
	cfg.DNS.Filter = config.DNSFilter{Enabled: true, Malware: true, Ads: true}
	a.running = cfg

	malURL := builtinBlocklists["malware"][0][0]
	adURL := builtinBlocklists["ads"][0][0]
	// Seed existing working files and a new cache.
	_ = d.WriteFile(blocklistSourcePath(malURL), []byte("# old\nold-mal.example\n"), 0o644)
	_ = d.WriteFile(blocklistSourcePath(adURL), []byte("# old\nold-ad.example\n"), 0o644)
	rawCache := `{"` + malURL + `":["new-mal.example"],"` + adURL + `":["new-ad.example"]}`
	_ = d.WriteFile(blocklistCachePath, []byte(rawCache), 0o644)

	ws.failPaths[blocklistSourcePath(adURL)] = errors.New("disk full")
	a.syncBlocklistOnBoot()

	gotMal, err1 := d.ReadFile(blocklistSourcePath(malURL))
	gotAd, err2 := d.ReadFile(blocklistSourcePath(adURL))
	if err1 != nil || err2 != nil {
		t.Fatalf("boot failure deleted existing working files: err1=%v err2=%v", err1, err2)
	}
	if !strings.Contains(string(gotMal), "old-mal.example") || !strings.Contains(string(gotAd), "old-ad.example") {
		t.Fatalf("boot failure left mixed files: mal=%q ad=%q", gotMal, gotAd)
	}
	a.blocklists.mu.Lock()
	if a.blocklists.lastErr == "" || a.blocklists.retryAt.IsZero() {
		t.Fatalf("boot failure must record error and schedule retry: err=%q retryAt=%v", a.blocklists.lastErr, a.blocklists.retryAt)
	}
	a.blocklists.mu.Unlock()
}

// A list left with nothing of its own (another list covers it, or the cap is
// reached) must stop filtering even if its old file cannot be deleted.
func TestBlocklistUnremovableFileStopsFiltering(t *testing.T) {
	var mu sync.Mutex
	bodies := map[string]string{"/list1": "a1.example\n", "/list2": "stale-b1.example\n"}
	savedRT := blocklistTransport
	blocklistTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(bodies[r.URL.Path])), Request: r}, nil
	})
	defer func() { blocklistTransport = savedRT }()
	set := func(l1, l2 string) {
		mu.Lock()
		bodies["/list1"], bodies["/list2"] = l1, l2
		mu.Unlock()
	}

	d := &Dry{Root: t.TempDir()}
	ws := &writeFailSys{liveDry: liveDry{d}, failRemove: map[string]error{}}
	a := New(ws, "test")
	url1, url2 := "https://lists.example/list1", "https://lists.example/list2"
	p1, p2 := blocklistSourcePath(url1), blocklistSourcePath(url2)
	cfg := config.Default([]string{"eth0", "eth1"})
	cfg.DNS.Filter = config.DNSFilter{Enabled: true, CustomLists: []string{url1, url2}}
	a.running = cfg
	active := func() string {
		got := a.existingBlocklistFiles(cfg)
		sort.Strings(got)
		return strings.Join(got, " ")
	}
	both := []string{p1, p2}
	sort.Strings(both)
	retrying := func() bool {
		a.blocklists.mu.Lock()
		defer a.blocklists.mu.Unlock()
		return !a.blocklists.retryAt.IsZero()
	}

	if info, err := a.RefreshBlocklists(); err != nil || info.Rules != 2 || active() != strings.Join(both, " ") {
		t.Fatalf("first refresh: %+v %v, active %s", info, err, active())
	}

	// list1 now covers list2, whose old file cannot be deleted.
	set("a1.example\nb1.example\n", "b1.example\n")
	ws.mu.Lock()
	ws.failRemove[p2] = errors.New("operation not permitted")
	ws.mu.Unlock()
	info, err := a.RefreshBlocklists()
	if err != nil || info.Rules != 2 {
		t.Fatalf("refresh with an unremovable file: %+v %v", info, err)
	}
	if active() != p1 {
		t.Errorf("the outdated file is still used for filtering: %s", active())
	}
	if !strings.Contains(info.Error, "operation not permitted") {
		t.Errorf("the failed removal is not reported: %q", info.Error)
	}
	if !retrying() {
		t.Error("no retry scheduled for the failed removal")
	}

	// The same after an agent restart, which publishes from the cache.
	b := New(ws, "test")
	b.running = cfg
	b.syncBlocklistOnBoot()
	if got := b.existingBlocklistFiles(cfg); len(got) != 1 || got[0] != p1 {
		t.Errorf("after a restart the outdated file is used again: %v", got)
	}
	b.blocklists.mu.Lock()
	if b.blocklists.retryAt.IsZero() || b.blocklists.lastErr == "" {
		t.Error("after a restart the failed removal is neither reported nor retried")
	}
	b.blocklists.mu.Unlock()

	// A list that has domains of its own again is used again.
	set("a1.example\n", "b2.example\n")
	if info, err = a.RefreshBlocklists(); err != nil || info.Error != "" || active() != strings.Join(both, " ") || retrying() {
		t.Errorf("list with domains again: %+v %v, active %s", info, err, active())
	}

	// Once the file can be deleted, the retry clears the error.
	set("a1.example\nb2.example\n", "b2.example\n")
	if info, _ = a.RefreshBlocklists(); info.Error == "" {
		t.Error("the second failed removal is not reported")
	}
	ws.mu.Lock()
	delete(ws.failRemove, p2)
	ws.mu.Unlock()
	if info, err = a.RefreshBlocklists(); err != nil || info.Error != "" || active() != p1 || retrying() {
		t.Errorf("after the file could be deleted: %+v %v, active %s", info, err, active())
	}
	if _, err := d.ReadFile(p2); err == nil {
		t.Error("the outdated file is still there")
	}
}
