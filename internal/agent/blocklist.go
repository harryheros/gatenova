package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/dnsproxy"
	"gatenova/internal/gen"
)

const (
	blocklistStorePath = StateDir + "/blocklist.txt"
	maxBlocklistBytes  = 20 << 20 // 20 MiB per list
	maxTotalRules      = 500_000
)

// shieldNova is where a ShieldNova list is published: a CDN first, which
// more networks can reach, and GitHub second.
func shieldNova(file string) []string {
	return []string{
		"https://cdn.jsdelivr.net/gh/harryheros/shieldnova@main/dist/" + file,
		"https://raw.githubusercontent.com/harryheros/shieldnova/main/dist/" + file,
	}
}

// builtinBlocklists are the lists the DNS filter offers: ShieldNova's
// hand-checked lists (github.com/harryheros/shieldnova), each with its
// copies. Broader lists go in as custom lists.
var builtinBlocklists = map[string][][]string{
	"malware": {shieldNova("shieldnova-security.txt")},
	"ads":     {shieldNova("shieldnova-ads.txt"), shieldNova("shieldnova-privacy.txt")},
}

// blocklistTransport is nil (the default) except in tests.
var blocklistTransport http.RoundTripper

// DNSFilterInfo is the live DNS filtering status returned in /v1/status.
type DNSFilterInfo struct {
	Enabled    bool                    `json:"enabled"`
	Rules      int                     `json:"rules"`
	Blocked    uint64                  `json:"blocked"`
	Updated    time.Time               `json:"updated,omitzero"`
	Error      string                  `json:"error,omitempty"`
	TopBlocked []dnsproxy.BlockedCount `json:"top_blocked,omitempty"`
}

type blocklistState struct {
	mu      sync.Mutex
	key     string
	updated time.Time
	rules   int
	lastErr string
	busy    bool
}

// blocklistSources lists the enabled lists, each as the copies to try in
// order; a custom list has one.
func blocklistSources(f config.DNSFilter) [][]string {
	var out [][]string
	if f.Malware {
		out = append(out, builtinBlocklists["malware"]...)
	}
	if f.Ads {
		out = append(out, builtinBlocklists["ads"]...)
	}
	for _, u := range f.CustomLists {
		out = append(out, []string{u})
	}
	return out
}

// demoFilterRules is a dry run's rule count, about ShieldNova's sizes.
func demoFilterRules(f config.DNSFilter) int {
	n := len(f.BlockedDomains) + 650*len(f.CustomLists)
	if f.Malware {
		n += 1202
	}
	if f.Ads {
		n += 141
	}
	return n
}

// blocklistCachePath keeps each list's last good copy, by its first URL,
// so a list that cannot be fetched keeps blocking what it held last time.
// It holds only the lists in use, so lists that were removed drop out.
var blocklistCachePath = StateDir + "/dns-lists.json"

// listLabel names a list in messages: its file for a built-in list, which
// has several copies, its host for a custom one.
func listLabel(mirrors []string) string {
	if len(mirrors) > 1 {
		if p, err := url.Parse(mirrors[0]); err == nil {
			return path.Base(p.Path)
		}
	}
	return feedHost(mirrors[0])
}

func blocklistURLs(f config.DNSFilter) []string {
	var urls []string
	for _, src := range blocklistSources(f) {
		urls = append(urls, src[0])
	}
	return urls
}

func (a *Agent) syncBlocklistOnBoot() {
	if a.sys.DryRun() {
		return
	}
	if b, err := a.sys.ReadFile(blocklistStorePath); err == nil && len(b) > 0 {
		_ = a.sys.WriteFile(gen.DNSBlocklistPath, b, 0o644)
	}
}

func (a *Agent) applyDNSFilter(cfg *config.Config) {
	if !cfg.DNS.Filter.Enabled {
		_ = a.sys.Remove(gen.DNSBlocklistPath)
		a.blocklists.mu.Lock()
		a.blocklists.key = ""
		a.blocklists.lastErr = ""
		a.blocklists.mu.Unlock()
		return
	}
	urls := blocklistURLs(cfg.DNS.Filter)
	key := strings.Join(urls, "\n")
	a.blocklists.mu.Lock()
	same := a.blocklists.key == key && !a.blocklists.updated.IsZero()
	a.blocklists.mu.Unlock()
	if !same {
		go func() { _, _ = a.RefreshBlocklists() }()
	}
}

func (a *Agent) blocklistLoop() {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for range t.C {
		a.mu.Lock()
		on := a.running != nil && a.running.DNS.Filter.Enabled
		a.mu.Unlock()
		if on {
			_, _ = a.RefreshBlocklists()
		}
	}
}

// fetchBlocklist reads a list from the first of its copies that answers
// with at least one domain.
func (a *Agent) fetchBlocklist(hc *http.Client, mirrors []string) (map[string]struct{}, error) {
	var last error
	for _, u := range mirrors {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		got, err := func() (map[string]struct{}, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return nil, errors.New("invalid list URL")
			}
			req.Header.Set("User-Agent", "GateNova/"+a.Version)
			resp, err := hc.Do(req)
			if err != nil {
				return nil, errors.New(unwrapURLErr(err))
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
			}
			out := map[string]struct{}{}
			dnsproxy.ParseBlocklist(io.LimitReader(resp.Body, maxBlocklistBytes), out, maxTotalRules)
			if len(out) == 0 {
				return nil, errors.New("no domains in the list")
			}
			return out, nil
		}()
		cancel()
		if err == nil {
			return got, nil
		}
		last = err
	}
	return nil, last
}

// RefreshBlocklists fetches all enabled preset and custom HTTPS blocklists,
// deduplicates them into a single file, and signals dns-proxy to reload.
func (a *Agent) RefreshBlocklists() (*DNSFilterInfo, error) {
	a.mu.Lock()
	cfg := a.running.Clone()
	a.mu.Unlock()
	if !cfg.DNS.Filter.Enabled {
		return &DNSFilterInfo{Enabled: false}, nil
	}

	a.blocklists.mu.Lock()
	if a.blocklists.busy {
		a.blocklists.mu.Unlock()
		return a.filterInfo(cfg), nil
	}
	a.blocklists.busy = true
	a.blocklists.mu.Unlock()
	defer func() {
		a.blocklists.mu.Lock()
		a.blocklists.busy = false
		a.blocklists.mu.Unlock()
	}()

	urls := blocklistURLs(cfg.DNS.Filter)
	if a.sys.DryRun() {
		a.blocklists.mu.Lock()
		a.blocklists.key = strings.Join(urls, "\n")
		a.blocklists.updated = time.Now()
		a.blocklists.rules = demoFilterRules(cfg.DNS.Filter)
		a.blocklists.lastErr = ""
		a.blocklists.mu.Unlock()
		return a.filterInfo(cfg), nil
	}

	domains := make(map[string]struct{}, 16384)
	var errs []string
	hc := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: safeBlocklistRedirect,
		Transport:     blocklistTransport,
	}
	last := map[string][]string{}
	if raw, err := a.sys.ReadFile(blocklistCachePath); err == nil {
		_ = json.Unmarshal(raw, &last)
	}
	keep := map[string][]string{}
	fetched := 0
	for _, mirrors := range blocklistSources(cfg.DNS.Filter) {
		var list []string
		if got, err := a.fetchBlocklist(hc, mirrors); err == nil {
			fetched++
			for d := range got {
				list = append(list, d)
			}
			sort.Strings(list)
		} else {
			list = last[mirrors[0]]
			msg := listLabel(mirrors) + ": " + err.Error()
			if len(list) > 0 {
				msg += ", using the last copy"
			}
			errs = append(errs, msg)
		}
		if len(list) > 0 {
			keep[mirrors[0]] = list
		}
		for _, d := range list {
			if len(domains) >= maxTotalRules {
				break
			}
			domains[d] = struct{}{}
		}
	}
	if b, err := json.Marshal(keep); err == nil {
		_ = a.sys.WriteFile(blocklistCachePath, b, 0o644)
	}

	if len(errs) > 0 && len(domains) == 0 && len(urls) > 0 {
		msg := strings.Join(errs, "; ")
		a.blocklists.mu.Lock()
		a.blocklists.lastErr = msg
		a.blocklists.mu.Unlock()
		return a.filterInfo(cfg), fmt.Errorf("failed to download blocklists: %s", msg)
	}

	list := make([]string, 0, len(domains))
	for d := range domains {
		list = append(list, d)
	}
	sort.Strings(list)
	var buf strings.Builder
	buf.WriteString("# Generated by GateNova DNS filter.\n")
	for _, d := range list {
		buf.WriteString(d)
		buf.WriteByte('\n')
	}
	data := []byte(buf.String())
	_ = a.sys.WriteFile(blocklistStorePath, data, 0o644)
	if err := a.sys.WriteFile(gen.DNSBlocklistPath, data, 0o644); err != nil {
		return a.filterInfo(cfg), err
	}
	a.resetDNSProxy()

	a.blocklists.mu.Lock()
	a.blocklists.key = strings.Join(urls, "\n")
	if fetched > 0 {
		a.blocklists.updated = time.Now()
	}
	a.blocklists.rules = len(list)
	a.blocklists.lastErr = strings.Join(errs, "; ")
	a.blocklists.mu.Unlock()
	a.events.Add(LevelInfo, "DNS filter lists refreshed (%d domains)", len(list))
	return a.filterInfo(cfg), nil
}

func (a *Agent) filterInfo(cfg *config.Config) *DNSFilterInfo {
	if !cfg.DNS.Filter.Enabled {
		return nil
	}
	a.blocklists.mu.Lock()
	info := &DNSFilterInfo{
		Enabled: true,
		Rules:   a.blocklists.rules,
		Updated: a.blocklists.updated,
		Error:   a.blocklists.lastErr,
	}
	a.blocklists.mu.Unlock()
	if a.sys.DryRun() {
		if info.Rules == 0 {
			info.Rules = demoFilterRules(cfg.DNS.Filter)
		}
		info.Blocked = 1482
		info.TopBlocked = []dnsproxy.BlockedCount{
			{Domain: "telemetry.adnetwork.example", Count: 412},
			{Domain: "track.metrics.example", Count: 289},
			{Domain: "pixel.ads.example", Count: 194},
		}
		return info
	}
	if raw, err := a.sys.ReadFile(gen.DNSProxyStatus); err == nil {
		var st dnsproxy.Status
		if json.Unmarshal(raw, &st) == nil {
			if st.FilterRules > 0 {
				info.Rules = st.FilterRules
			}
			info.Blocked = st.Blocked
			info.TopBlocked = st.TopBlocked
		}
	}
	return info
}

func safeBlocklistRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	if req.URL.Scheme != "https" {
		return errors.New("redirect to non-HTTPS URL refused")
	}
	host := req.URL.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return errors.New("redirect to local address refused")
		}
	} else if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".local") {
		return errors.New("redirect to local host refused")
	}
	return nil
}

func unwrapURLErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err.Error()
	}
	return err.Error()
}
