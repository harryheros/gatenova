package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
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

// blocklistMaxRules is the combined rule cap across all active filter lists
// (overridden in tests to exercise multi-source capping without 500k rows).
var (
	blocklistMaxRules      = maxTotalRules
	blocklistRetryDelay    = 2 * time.Minute
	blocklistDailyInterval = 24 * time.Hour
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
	mu             sync.Mutex
	key            string
	updated        time.Time
	rules          int
	lastErr        string
	busy           bool
	pending        bool
	retryAt        time.Time
	retryKick      chan struct{}
	published      map[string][]string // primaryURL -> last successfully published capped domains
	publishedRules int
	// stale holds outdated list files that could not be deleted, so that
	// they are not used for filtering.
	stale map[string]bool
}

func newBlocklistState() *blocklistState {
	return &blocklistState{
		retryKick: make(chan struct{}, 1),
		published: map[string][]string{},
	}
}

func (s *blocklistState) scheduleRetryLocked(now time.Time) {
	s.retryAt = now.Add(blocklistRetryDelay)
	if s.retryKick != nil {
		select {
		case s.retryKick <- struct{}{}:
		default:
		}
	}
}

func (s *blocklistState) clearRetryLocked() {
	s.retryAt = time.Time{}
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

func blocklistSourcePath(primaryURL string) string {
	sum := sha256.Sum256([]byte(primaryURL))
	return filepath.Join(gen.DNSBlocklistDir, hex.EncodeToString(sum[:8])+".txt")
}

// existingBlocklistFiles returns the per-source list files that currently
// exist on disk (non-empty) for the enabled filter sources, without outdated
// ones that could not be deleted. Uses directory metadata rather than reading
// multi-megabyte files under a.mu.
func (a *Agent) existingBlocklistFiles(cfg *config.Config) []string {
	if !cfg.DNS.Filter.Enabled {
		return nil
	}
	entries, err := a.sys.ReadDir(gen.DNSBlocklistDir)
	if err != nil {
		return nil
	}
	nonEmpty := make(map[string]bool, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Size() > 0 {
			nonEmpty[filepath.Join(gen.DNSBlocklistDir, e.Name())] = true
		}
	}
	a.blocklists.mu.Lock()
	for p := range a.blocklists.stale {
		delete(nonEmpty, p)
	}
	a.blocklists.mu.Unlock()
	var out []string
	for _, mirrors := range blocklistSources(cfg.DNS.Filter) {
		p := blocklistSourcePath(mirrors[0])
		if nonEmpty[p] {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func renderBlocklistFile(domains []string) []byte {
	var buf strings.Builder
	buf.WriteString("# Generated by GateNova DNS filter.\n")
	for _, d := range domains {
		buf.WriteString(d)
		buf.WriteByte('\n')
	}
	return []byte(buf.String())
}

func capBlocklistSources(sources [][]string, byURL map[string][]string) (map[string][]string, []string) {
	seen := make(map[string]struct{}, 16384)
	emitKeep := map[string][]string{}
	for _, mirrors := range sources {
		src := mirrors[0]
		var capped []string
		for _, d := range byURL[src] {
			if _, dup := seen[d]; dup {
				continue
			}
			if len(seen) >= blocklistMaxRules {
				break
			}
			seen[d] = struct{}{}
			capped = append(capped, d)
		}
		if len(capped) > 0 {
			emitKeep[src] = capped
		}
	}
	combined := make([]string, 0, len(seen))
	for d := range seen {
		combined = append(combined, d)
	}
	sort.Strings(combined)
	return emitKeep, combined
}

func (a *Agent) writeBlocklistSourceFile(primaryURL string, domains []string) error {
	return a.sys.WriteFile(blocklistSourcePath(primaryURL), renderBlocklistFile(domains), 0o644)
}

// publishBlocklistRuntime writes all active per-source blocklist files and the
// combined runtime blocklist file. If any write fails, every file modified
// during this call is restored to its previous content (or removed if newly
// created) so the last known working lists remain intact and consistent.
// cleanupErr reports outdated files that could not be deleted: the new lists
// are in place and those files are no longer used, but it is worth a retry.
func (a *Agent) publishBlocklistRuntime(sources [][]string, emitKeep map[string][]string, combinedData []byte) (cleanupErr, err error) {
	prevContent := make(map[string][]byte, len(sources))
	existed := make(map[string]bool, len(sources))
	for _, mirrors := range sources {
		p := blocklistSourcePath(mirrors[0])
		if b, err := a.sys.ReadFile(p); err == nil {
			prevContent[p] = b
			existed[p] = true
		}
	}

	var written []string
	rollback := func(cause error) error {
		var rbErrs []string
		for _, p := range written {
			if existed[p] {
				if err := a.sys.WriteFile(p, prevContent[p], 0o644); err != nil {
					rbErrs = append(rbErrs, filepath.Base(p)+": "+err.Error())
				}
			} else {
				if err := a.sys.Remove(p); err != nil {
					rbErrs = append(rbErrs, filepath.Base(p)+": "+err.Error())
				}
			}
		}
		if len(rbErrs) > 0 {
			return fmt.Errorf("%w (rollback failed: %s)", cause, strings.Join(rbErrs, "; "))
		}
		return cause
	}

	keepFiles := map[string]bool{}
	for _, mirrors := range sources {
		src := mirrors[0]
		srcDomains := emitKeep[src]
		if len(srcDomains) == 0 {
			continue
		}
		p := blocklistSourcePath(src)
		if err := a.writeBlocklistSourceFile(src, srcDomains); err != nil {
			return nil, rollback(fmt.Errorf("%s: %w", listLabel(mirrors), err))
		}
		written = append(written, p)
		keepFiles[p] = true
	}

	if err := a.sys.WriteFile(gen.DNSBlocklistPath, combinedData, 0o644); err != nil {
		return nil, rollback(fmt.Errorf("combined blocklist: %w", err))
	}

	return a.cleanupBlocklistDir(keepFiles), nil
}

// cleanupBlocklistDir deletes the list files not in keep. Those it cannot
// delete are remembered as stale, so that they stop filtering all the same.
func (a *Agent) cleanupBlocklistDir(keep map[string]bool) error {
	entries, err := a.sys.ReadDir(gen.DNSBlocklistDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("outdated list files: %w", err)
	}
	stale := map[string]bool{}
	var firstErr error
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(gen.DNSBlocklistDir, e.Name())
		if keep[p] {
			continue
		}
		if err := a.sys.Remove(p); err != nil {
			stale[p] = true
			if firstErr == nil {
				firstErr = fmt.Errorf("outdated list file not deleted: %w", err)
			}
		}
	}
	a.blocklists.mu.Lock()
	a.blocklists.stale = stale
	a.blocklists.mu.Unlock()
	return firstErr
}

func (a *Agent) syncBlocklistOnBoot() {
	if a.sys.DryRun() {
		return
	}
	if a.running == nil || !a.running.DNS.Filter.Enabled {
		_ = a.cleanupBlocklistDir(nil) // filtering is off: no list file is used
		return
	}
	sources := blocklistSources(a.running.DNS.Filter)
	if raw, err := a.sys.ReadFile(blocklistCachePath); err == nil {
		cached := map[string][]string{}
		if uerr := json.Unmarshal(raw, &cached); uerr == nil {
			emitKeep, combined := capBlocklistSources(sources, cached)
			data := renderBlocklistFile(combined)
			cleanupErr, pubErr := a.publishBlocklistRuntime(sources, emitKeep, data)
			if pubErr != nil {
				slog.Warn("boot blocklist publish failed", "err", pubErr)
				a.blocklists.mu.Lock()
				a.blocklists.lastErr = "publish failed: " + pubErr.Error()
				a.blocklists.scheduleRetryLocked(time.Now())
				a.blocklists.mu.Unlock()
				return
			}
			a.blocklists.mu.Lock()
			a.blocklists.published = emitKeep
			a.blocklists.publishedRules = len(combined)
			a.blocklists.rules = len(combined)
			a.blocklists.lastErr = ""
			if cleanupErr != nil {
				a.blocklists.lastErr = cleanupErr.Error()
				a.blocklists.scheduleRetryLocked(time.Now())
			}
			a.blocklists.mu.Unlock()
			return
		} else {
			slog.Warn("boot blocklist cache decode failed", "err", uerr)
			a.blocklists.mu.Lock()
			a.blocklists.lastErr = "cached blocklist decode: " + uerr.Error()
			a.blocklists.scheduleRetryLocked(time.Now())
			a.blocklists.mu.Unlock()
		}
	}
	// Fallback when no structured per-source cache exists yet (e.g. first boot
	// after upgrading from 1.4.1): restore the combined blocklist file.
	if b, err := a.sys.ReadFile(blocklistStorePath); err == nil && len(b) > 0 {
		if werr := a.sys.WriteFile(gen.DNSBlocklistPath, b, 0o644); werr != nil {
			slog.Warn("boot combined blocklist restore failed", "err", werr)
			a.blocklists.mu.Lock()
			a.blocklists.lastErr = "restore blocklist: " + werr.Error()
			a.blocklists.scheduleRetryLocked(time.Now())
			a.blocklists.mu.Unlock()
		}
	}
}

func (a *Agent) applyDNSFilter(cfg *config.Config) {
	if !cfg.DNS.Filter.Enabled {
		_ = a.sys.Remove(gen.DNSBlocklistPath)
		_ = a.cleanupBlocklistDir(nil) // filtering is off: no list file is used
		a.blocklists.mu.Lock()
		a.blocklists.key = ""
		a.blocklists.lastErr = ""
		a.blocklists.rules = 0
		a.blocklists.published = map[string][]string{}
		a.blocklists.publishedRules = 0
		a.blocklists.clearRetryLocked()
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
	daily := time.NewTicker(blocklistDailyInterval)
	defer daily.Stop()
	for {
		a.blocklists.mu.Lock()
		retryAt := a.blocklists.retryAt
		kick := a.blocklists.retryKick
		a.blocklists.mu.Unlock()

		var retryCh <-chan time.Time
		var retryTimer *time.Timer
		if !retryAt.IsZero() {
			wait := time.Until(retryAt)
			if wait < 0 {
				wait = 0
			}
			retryTimer = time.NewTimer(wait)
			retryCh = retryTimer.C
		}

		trigger := false
		select {
		case <-daily.C:
			trigger = true
		case <-retryCh:
			trigger = true
		case <-kick:
		}
		if retryTimer != nil && !retryTimer.Stop() {
			select {
			case <-retryTimer.C:
			default:
			}
		}
		if trigger {
			a.mu.Lock()
			on := a.running != nil && a.running.DNS.Filter.Enabled
			a.mu.Unlock()
			if on {
				_, _ = a.RefreshBlocklists()
			} else {
				a.blocklists.mu.Lock()
				a.blocklists.clearRetryLocked()
				a.blocklists.mu.Unlock()
			}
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
			dnsproxy.ParseBlocklist(io.LimitReader(resp.Body, maxBlocklistBytes), out, blocklistMaxRules)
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
// enforces the combined maxTotalRules cap across all sources, writes per-source
// list files for DNSNova, and triggers an immediate filter reload.
func (a *Agent) RefreshBlocklists() (*DNSFilterInfo, error) {
	a.blocklists.mu.Lock()
	if a.blocklists.busy {
		a.blocklists.pending = true
		a.blocklists.mu.Unlock()
		a.mu.Lock()
		cfg := a.running.Clone()
		a.mu.Unlock()
		return a.filterInfo(cfg), nil
	}
	a.blocklists.busy = true
	a.blocklists.pending = false
	a.blocklists.mu.Unlock()

	defer func() {
		a.blocklists.mu.Lock()
		rerun := a.blocklists.pending
		a.blocklists.pending = false
		a.blocklists.busy = false
		a.blocklists.mu.Unlock()
		if rerun {
			go func() { _, _ = a.RefreshBlocklists() }()
		}
	}()

	a.mu.Lock()
	cfg := a.running.Clone()
	a.mu.Unlock()
	if !cfg.DNS.Filter.Enabled {
		return &DNSFilterInfo{Enabled: false}, nil
	}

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
	// cacheKeep preserves each active source's own un-deduplicated copy so
	// disabling an earlier list never strips overlapping domains from a later
	// list's fallback cache. emitKeep holds the combined-cap slices written to
	// /run/gatenova/lists/*.txt so total rules loaded by DNSNova <= blocklistMaxRules.
	sources := blocklistSources(cfg.DNS.Filter)
	cacheKeep := map[string][]string{}
	fetched := 0
	for _, mirrors := range sources {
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
			cacheKeep[mirrors[0]] = list
		}
	}
	emitKeep, list := capBlocklistSources(sources, cacheKeep)

	// Re-check running config before touching disk: if filtering was turned off
	// while downloads were in flight, abort cleanly instead of resurrecting files.
	a.mu.Lock()
	stillEnabled := a.running != nil && a.running.DNS.Filter.Enabled
	currentURLs := ""
	if stillEnabled {
		currentURLs = strings.Join(blocklistURLs(a.running.DNS.Filter), "\n")
	}
	a.mu.Unlock()
	if !stillEnabled {
		_ = a.sys.Remove(gen.DNSBlocklistPath)
		_ = a.cleanupBlocklistDir(nil) // filtering is off: no list file is used
		a.blocklists.mu.Lock()
		a.blocklists.published = map[string][]string{}
		a.blocklists.publishedRules = 0
		a.blocklists.rules = 0
		a.blocklists.clearRetryLocked()
		a.blocklists.mu.Unlock()
		return &DNSFilterInfo{Enabled: false}, nil
	}
	if currentURLs != strings.Join(urls, "\n") {
		a.blocklists.mu.Lock()
		a.blocklists.pending = true
		a.blocklists.mu.Unlock()
		return a.filterInfo(cfg), nil
	}

	retryNeeded := false
	if b, err := json.Marshal(cacheKeep); err != nil {
		errs = append(errs, "cache encode: "+err.Error())
		retryNeeded = true
	} else if err := a.sys.WriteFile(blocklistCachePath, b, 0o644); err != nil {
		errs = append(errs, "cache save: "+err.Error())
		retryNeeded = true
	}

	if len(errs) > 0 && len(list) == 0 && len(urls) > 0 {
		msg := strings.Join(errs, "; ")
		a.blocklists.mu.Lock()
		a.blocklists.lastErr = msg
		a.blocklists.scheduleRetryLocked(time.Now())
		a.blocklists.mu.Unlock()
		return a.filterInfo(cfg), fmt.Errorf("failed to download blocklists: %s", msg)
	}

	data := renderBlocklistFile(list)
	// Publish per-source files and combined runtime list together; if any write
	// fails, modified files are rolled back so the last known working lists stay
	// active and consistent, and a short retry is scheduled.
	cleanupErr, pubErr := a.publishBlocklistRuntime(sources, emitKeep, data)
	if pubErr != nil {
		errs = append(errs, "publish failed: "+pubErr.Error())
		msg := strings.Join(errs, "; ")
		a.blocklists.mu.Lock()
		a.blocklists.lastErr = msg
		a.blocklists.scheduleRetryLocked(time.Now())
		a.blocklists.mu.Unlock()
		a.events.Add(LevelWarn, "DNS filter list update failed; keeping previous lists: %v", pubErr)
		return a.filterInfo(cfg), fmt.Errorf("failed to publish blocklists: %w", pubErr)
	}
	if cleanupErr != nil {
		errs = append(errs, cleanupErr.Error())
		retryNeeded = true
	}

	if err := a.sys.WriteFile(blocklistStorePath, data, 0o644); err != nil {
		errs = append(errs, "persistent store save: "+err.Error())
		retryNeeded = true
	}
	// Reconcile dnsnova.toml in case new list files were created, and ask
	// DNSNova over its control socket to reload updated list files immediately.
	a.reconcileDNSOnce()
	if _, statErr := os.Stat(a.dnsNova.client.sock); statErr == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if uerr := a.dnsNova.client.UpdateFilter(ctx); uerr != nil {
			errs = append(errs, "resolver reload: "+uerr.Error())
			retryNeeded = true
		}
		cancel()
	}

	a.blocklists.mu.Lock()
	a.blocklists.published = emitKeep
	a.blocklists.publishedRules = len(list)
	a.blocklists.rules = len(list)
	if fetched > 0 || len(urls) == 0 {
		a.blocklists.updated = time.Now()
	}
	a.blocklists.lastErr = strings.Join(errs, "; ")
	if retryNeeded {
		a.blocklists.scheduleRetryLocked(time.Now())
	} else {
		a.blocklists.key = strings.Join(urls, "\n")
		a.blocklists.clearRetryLocked()
	}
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
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if st, err := a.dnsNova.client.Status(ctx); err == nil {
		if st.Filter.Rules > 0 {
			info.Rules = st.Filter.Rules
		}
		if info.Error == "" {
			var listErrs []string
			for _, l := range st.Filter.Lists {
				if l.Error != "" {
					listErrs = append(listErrs, l.Error)
				}
			}
			if len(listErrs) > 0 {
				info.Error = strings.Join(listErrs, "; ")
			}
		}
	}
	if stats, err := a.dnsNova.client.Stats(ctx, "24h"); err == nil && stats != nil {
		info.Blocked = stats.Sources["blocked"]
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
