package agent

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
)

const (
	threatV4StorePath  = StateDir + "/threat-v4.txt"
	threatV6StorePath  = StateDir + "/threat-v6.txt"
	maxThreatFeedBytes = 20 << 20 // 20 MiB per feed
	maxThreatIPs       = 150_000
	threatBatchSize    = 500
)

var builtinThreatFeeds = map[string]string{
	"malware":  "https://www.spamhaus.org/drop/drop.txt",
	"scanners": "https://cinsscore.com/list/ci-badguys.txt",
}

// protectedThreatPrefixes are never accepted from external threat feeds so
// a malformed or compromised feed cannot block LAN, loopback, or core ranges.
var protectedThreatPrefixes = func() []netip.Prefix {
	raw := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
		"224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "::ffff:0.0.0.0/96", "fc00::/7", "fe80::/10", "ff00::/8",
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// ThreatFeedInfo is the live status returned by /v1/firewall/feeds.
type ThreatFeedInfo struct {
	Enabled bool      `json:"enabled"`
	IPv4    int       `json:"ipv4"`
	IPv6    int       `json:"ipv6"`
	Blocked uint64    `json:"blocked"`
	Updated time.Time `json:"updated,omitzero"`
	Error   string    `json:"error,omitempty"`
}

type threatFeedState struct {
	mu      sync.Mutex
	key     string
	updated time.Time
	ipv4    int
	ipv6    int
	lastErr string
	busy    bool
}

func threatFeedURLs(tf config.ThreatFeeds) []string {
	var urls []string
	if tf.Malware {
		urls = append(urls, builtinThreatFeeds["malware"])
	}
	if tf.Scanners {
		urls = append(urls, builtinThreatFeeds["scanners"])
	}
	urls = append(urls, tf.CustomLists...)
	return urls
}

// ParseThreatIPs parses plain IP addresses and CIDR netblocks from a threat
// intelligence feed, stripping `#` and `;` comments and discarding private,
// loopback, multicast, or overly broad ranges.
func ParseThreatIPs(r io.Reader, v4, v6 map[string]struct{}, limit int) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		if len(v4)+len(v6) >= limit {
			break
		}
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Some feeds append metadata separated by whitespace or commas.
		token := line
		if i := strings.IndexAny(token, " \t,"); i >= 0 {
			token = token[:i]
		}
		if pfx, ok := parseSafeThreatPrefix(token); ok {
			s := formatThreatPrefix(pfx)
			if pfx.Addr().Is4() {
				v4[s] = struct{}{}
			} else {
				v6[s] = struct{}{}
			}
		}
	}
}

func parseSafeThreatPrefix(token string) (netip.Prefix, bool) {
	var pfx netip.Prefix
	if strings.Contains(token, "/") {
		p, err := netip.ParsePrefix(token)
		if err != nil || p.Addr().Zone() != "" {
			return netip.Prefix{}, false
		}
		pfx = p.Masked()
	} else {
		a, err := netip.ParseAddr(token)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, false
		}
		a = a.Unmap()
		if a.Is4() {
			pfx = netip.PrefixFrom(a, 32)
		} else {
			pfx = netip.PrefixFrom(a, 128)
		}
	}
	if pfx.Addr().Is4() && pfx.Bits() < 8 {
		return netip.Prefix{}, false
	}
	if pfx.Addr().Is6() && pfx.Bits() < 16 {
		return netip.Prefix{}, false
	}
	for _, prot := range protectedThreatPrefixes {
		if pfx.Overlaps(prot) {
			return netip.Prefix{}, false
		}
	}
	return pfx, true
}

func formatThreatPrefix(p netip.Prefix) string {
	if (p.Addr().Is4() && p.Bits() == 32) || (p.Addr().Is6() && p.Bits() == 128) {
		return p.Addr().String()
	}
	return p.String()
}

func buildThreatNftScript(v4, v6 []string) string {
	var b strings.Builder
	b.WriteString("flush set inet gatenova threat_v4\n")
	b.WriteString("flush set inet gatenova threat_v6\n")
	writeBatches := func(setName string, items []string) {
		for i := 0; i < len(items); i += threatBatchSize {
			end := i + threatBatchSize
			if end > len(items) {
				end = len(items)
			}
			fmt.Fprintf(&b, "add element inet gatenova %s { %s }\n", setName, strings.Join(items[i:end], ", "))
		}
	}
	writeBatches("threat_v4", v4)
	writeBatches("threat_v6", v6)
	return b.String()
}

func readCachedList(sys System, path string) []string {
	raw, err := sys.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil
	}
	v4 := map[string]struct{}{}
	v6 := map[string]struct{}{}
	ParseThreatIPs(strings.NewReader(string(raw)), v4, v6, maxThreatIPs)
	out := make([]string, 0, len(v4)+len(v6))
	for s := range v4 {
		out = append(out, s)
	}
	for s := range v6 {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// loadThreatSetsFromDisk populates the kernel threat sets from cached feed
// files immediately after a firewall table reload so protection never lapses.
func (a *Agent) loadThreatSetsFromDisk(cfg *config.Config) {
	if a.sys.DryRun() || cfg == nil || !cfg.Firewall.ThreatFeeds.Enabled {
		return
	}
	v4 := readCachedList(a.sys, threatV4StorePath)
	v6 := readCachedList(a.sys, threatV6StorePath)
	if len(v4) == 0 && len(v6) == 0 {
		return
	}
	script := buildThreatNftScript(v4, v6)
	if _, err := a.sys.RunStdin(script, "nft", "-f", "-"); err == nil {
		a.threatFeeds.mu.Lock()
		a.threatFeeds.ipv4 = len(v4)
		a.threatFeeds.ipv6 = len(v6)
		a.threatFeeds.mu.Unlock()
	}
}

func (a *Agent) applyThreatFeeds(cfg *config.Config) {
	if !cfg.Firewall.ThreatFeeds.Enabled {
		a.threatFeeds.mu.Lock()
		a.threatFeeds.key = ""
		a.threatFeeds.ipv4 = 0
		a.threatFeeds.ipv6 = 0
		a.threatFeeds.lastErr = ""
		a.threatFeeds.mu.Unlock()
		return
	}
	urls := threatFeedURLs(cfg.Firewall.ThreatFeeds)
	key := strings.Join(urls, "\n")
	a.threatFeeds.mu.Lock()
	same := a.threatFeeds.key == key && !a.threatFeeds.updated.IsZero()
	a.threatFeeds.mu.Unlock()
	if !same {
		go func() { _, _ = a.RefreshThreatFeeds() }()
	}
}

func (a *Agent) threatFeedLoop() {
	t := time.NewTicker(12 * time.Hour)
	defer t.Stop()
	for range t.C {
		a.mu.Lock()
		on := a.running != nil && a.running.Firewall.ThreatFeeds.Enabled
		a.mu.Unlock()
		if on {
			_, _ = a.RefreshThreatFeeds()
		}
	}
}

// RefreshThreatFeeds downloads all enabled threat IP feeds, filters unsafe
// entries, caches them to disk, and atomically reloads the kernel firewall sets.
func (a *Agent) RefreshThreatFeeds() (*ThreatFeedInfo, error) {
	a.mu.Lock()
	cfg := a.running.Clone()
	a.mu.Unlock()
	if !cfg.Firewall.ThreatFeeds.Enabled {
		return &ThreatFeedInfo{Enabled: false}, nil
	}

	a.threatFeeds.mu.Lock()
	if a.threatFeeds.busy {
		a.threatFeeds.mu.Unlock()
		return a.ThreatFeedStatus(), nil
	}
	a.threatFeeds.busy = true
	a.threatFeeds.mu.Unlock()
	defer func() {
		a.threatFeeds.mu.Lock()
		a.threatFeeds.busy = false
		a.threatFeeds.mu.Unlock()
	}()

	urls := threatFeedURLs(cfg.Firewall.ThreatFeeds)
	if a.sys.DryRun() {
		a.threatFeeds.mu.Lock()
		a.threatFeeds.key = strings.Join(urls, "\n")
		a.threatFeeds.updated = time.Now()
		n4 := 0
		if cfg.Firewall.ThreatFeeds.Malware {
			n4 += 1380
		}
		if cfg.Firewall.ThreatFeeds.Scanners {
			n4 += 14820
		}
		n4 += len(cfg.Firewall.ThreatFeeds.CustomLists) * 650
		a.threatFeeds.ipv4 = n4
		a.threatFeeds.ipv6 = len(urls) * 42
		a.threatFeeds.lastErr = ""
		a.threatFeeds.mu.Unlock()
		return a.ThreatFeedStatus(), nil
	}

	v4Map := make(map[string]struct{}, 8192)
	v6Map := make(map[string]struct{}, 256)
	var errs []string
	hc := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: safeBlocklistRedirect,
	}
	for _, u := range urls {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			cancel()
			errs = append(errs, "invalid feed URL")
			continue
		}
		req.Header.Set("User-Agent", "GateNova/"+a.Version)
		resp, err := hc.Do(req)
		if err != nil {
			cancel()
			errs = append(errs, unwrapURLErr(err))
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			cancel()
			errs = append(errs, fmt.Sprintf("HTTP %d", resp.StatusCode))
			continue
		}
		ParseThreatIPs(io.LimitReader(resp.Body, maxThreatFeedBytes), v4Map, v6Map, maxThreatIPs)
		resp.Body.Close()
		cancel()
	}

	if len(errs) > 0 && len(v4Map) == 0 && len(v6Map) == 0 && len(urls) > 0 {
		msg := strings.Join(errs, "; ")
		a.threatFeeds.mu.Lock()
		a.threatFeeds.lastErr = msg
		a.threatFeeds.mu.Unlock()
		return a.ThreatFeedStatus(), fmt.Errorf("failed to download threat feeds: %s", msg)
	}

	v4 := make([]string, 0, len(v4Map))
	for s := range v4Map {
		v4 = append(v4, s)
	}
	sort.Strings(v4)
	v6 := make([]string, 0, len(v6Map))
	for s := range v6Map {
		v6 = append(v6, s)
	}
	sort.Strings(v6)

	_ = a.sys.WriteFile(threatV4StorePath, []byte(strings.Join(v4, "\n")+"\n"), 0o644)
	_ = a.sys.WriteFile(threatV6StorePath, []byte(strings.Join(v6, "\n")+"\n"), 0o644)

	if _, err := a.sys.RunStdin(buildThreatNftScript(v4, v6), "nft", "-f", "-"); err != nil {
		a.threatFeeds.mu.Lock()
		a.threatFeeds.lastErr = err.Error()
		a.threatFeeds.mu.Unlock()
		return a.ThreatFeedStatus(), fmt.Errorf("failed to load threat sets: %w", err)
	}

	a.threatFeeds.mu.Lock()
	a.threatFeeds.key = strings.Join(urls, "\n")
	a.threatFeeds.updated = time.Now()
	a.threatFeeds.ipv4 = len(v4)
	a.threatFeeds.ipv6 = len(v6)
	a.threatFeeds.lastErr = strings.Join(errs, "; ")
	a.threatFeeds.mu.Unlock()
	a.events.Add(LevelInfo, "Threat IP feeds refreshed (%d IPv4, %d IPv6 entries)", len(v4), len(v6))
	return a.ThreatFeedStatus(), nil
}

// ThreatFeedStatus returns the current threat feed counters and sync metadata.
func (a *Agent) ThreatFeedStatus() *ThreatFeedInfo {
	a.mu.Lock()
	cfg := a.running
	a.mu.Unlock()
	if cfg == nil || !cfg.Firewall.ThreatFeeds.Enabled {
		return &ThreatFeedInfo{Enabled: false}
	}
	a.threatFeeds.mu.Lock()
	info := &ThreatFeedInfo{
		Enabled: true,
		IPv4:    a.threatFeeds.ipv4,
		IPv6:    a.threatFeeds.ipv6,
		Updated: a.threatFeeds.updated,
		Error:   a.threatFeeds.lastErr,
	}
	a.threatFeeds.mu.Unlock()
	if a.sys.DryRun() {
		if info.IPv4 == 0 && info.IPv6 == 0 {
			if cfg.Firewall.ThreatFeeds.Malware {
				info.IPv4 += 1380
			}
			if cfg.Firewall.ThreatFeeds.Scanners {
				info.IPv4 += 14820
			}
			info.IPv4 += len(cfg.Firewall.ThreatFeeds.CustomLists) * 650
			info.IPv6 = len(threatFeedURLs(cfg.Firewall.ThreatFeeds)) * 42
		}
		info.Blocked = 86
		return info
	}
	st := a.stats.FirewallStats(a.sys, cfg)
	if c, ok := st.System["threat-feed"]; ok {
		info.Blocked = c.Packets
	}
	return info
}
