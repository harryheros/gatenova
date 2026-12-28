package agent

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

// fullDisk refuses one file, the way atomicWrite does: the error names a
// temporary file, a different one every time.
type fullDisk struct {
	liveDry
	path string
	n    *int
}

func (s fullDisk) WriteFile(path string, data []byte, mode os.FileMode) error {
	if path == s.path && (path != gen.NftPath || strings.Contains(string(data), "add element")) {
		*s.n++
		return &os.PathError{Op: "write", Path: fmt.Sprintf("/run/.gn-%d", *s.n), Err: fmt.Errorf("no space left on device")}
	}
	return s.liveDry.WriteFile(path, data, mode)
}

func listAgent(t *testing.T) (*Agent, *Dry) {
	t.Helper()
	a, d := newDry(t)
	writeSnapshot(t, d.Root, testSnapshot())
	a.running.Firewall.Countries = config.Countries{Enabled: true, Mode: config.CountryBlock, Codes: []string{"RU"}}
	return a, d
}

// Lists that cannot be written are one problem, however often the firewall
// is loaded meanwhile.
func TestListWriteFailureReportedOnce(t *testing.T) {
	a, d := listAgent(t)
	sys := fullDisk{liveDry{d}, gen.NftPath, new(int)}
	a.sys = sys
	for range 3 {
		if err := a.installFirewall(a.running, "", false); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	for _, e := range a.events.List(100) {
		if strings.Contains(e.Text, "no space left") {
			n++
		}
	}
	if *sys.n != 3 || n != 1 {
		t.Fatalf("%d failures were reported %d times", *sys.n, n)
	}
}

// Newer country lists that cannot be saved are tried again later and later,
// not downloaded again every minute.
func TestCountrySaveFailureBacksOff(t *testing.T) {
	src := newIPNova(onlineDate, map[string]string{"country/ipv4/RU.txt": "5.3.0.0/16\n", "country/ipv6/RU.txt": "2a00:1fa0::/29\n"})
	srv := httptest.NewServer(src)
	defer srv.Close()
	a, d := listAgent(t)
	a.running.Firewall.Countries.Update = true
	a.running.Firewall.Countries.Mirror = srv.URL + "/data/"
	a.sys = fullDisk{liveDry{d}, countryOnlinePath, new(int)}
	a.country.nextTry = time.Now()
	for i, want := range []time.Duration{4 * time.Minute, 14 * time.Minute} {
		if _, err := a.RefreshCountries(); err == nil {
			t.Fatal("a list that could not be saved was reported as updated")
		}
		if wait := time.Until(a.country.nextTry); wait < want {
			t.Errorf("failure %d: tried again in %v", i+1, wait.Round(time.Second))
		}
	}
}

type slowFeed struct {
	started, gate chan struct{}
	first         bool
}

func (s *slowFeed) RoundTrip(r *http.Request) (*http.Response, error) {
	if !s.first {
		s.first = true
		close(s.started)
		<-s.gate
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("8.8.8.8\n")), Request: r}, nil
}

// Threat sources that change during a download are fetched next, not when
// the old ones would have been due, 12 hours later.
func TestThreatSourcesChangedDuringRefresh(t *testing.T) {
	a, d := newDry(t)
	a.running.Firewall.ThreatFeeds = config.ThreatFeeds{Enabled: true, CustomLists: []string{"https://one.example.com/a"}}
	a.sys = liveDry{d}
	f := &slowFeed{started: make(chan struct{}), gate: make(chan struct{})}
	old := http.DefaultTransport
	http.DefaultTransport = f
	defer func() { http.DefaultTransport = old }()
	done := make(chan struct{})
	go func() { _, _ = a.RefreshThreatFeeds(); close(done) }()
	<-f.started
	a.mu.Lock()
	next := a.running.Clone()
	next.Firewall.ThreatFeeds.CustomLists = []string{"https://two.example.com/b"}
	a.running = next
	a.mu.Unlock()
	close(f.gate)
	<-done
	if wait := time.Until(a.threatFeeds.nextTry); wait > time.Minute {
		t.Errorf("the new source is fetched in %v", wait.Round(time.Minute))
	}
	if e := a.ThreatFeedStatus().Error; e != "" {
		t.Errorf("a change of settings is shown as an error: %q", e)
	}
	if _, err := a.RefreshThreatFeeds(); err != nil || a.threatFeeds.ipv4 != 1 {
		t.Errorf("new source: %d entries, %v", a.threatFeeds.ipv4, err)
	}
}
