package dnsproxy

import (
	"bufio"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
)

const (
	maxFilterEntries = 500_000
	maxTrackedTop    = 2000
)

// BlockedCount is one entry in the top-blocked domains list.
type BlockedCount struct {
	Domain string `json:"domain"`
	Count  uint64 `json:"count"`
}

// DomainFilter matches queried domains (exact and parent suffixes) against
// loaded blocklists and explicit allowlist overrides.
type DomainFilter struct {
	file    string
	blocked []string
	allowed []string

	mu        sync.RWMutex
	denySet   map[string]struct{}
	allowSet  map[string]struct{}
	statMu    sync.Mutex
	total     uint64
	perDomain map[string]uint64
}

func NewDomainFilter(file string, blocked, allowed []string) *DomainFilter {
	f := &DomainFilter{
		file:      file,
		blocked:   blocked,
		allowed:   allowed,
		perDomain: map[string]uint64{},
	}
	f.Reload()
	return f
}

// Reload loads the configured blocklist file and inline domain lists atomically.
func (f *DomainFilter) Reload() {
	deny := make(map[string]struct{}, len(f.blocked))
	allow := make(map[string]struct{}, len(f.allowed))
	for _, d := range f.allowed {
		if n := NormalizeDomain(d); n != "" {
			allow[n] = struct{}{}
		}
	}
	for _, d := range f.blocked {
		if n := NormalizeDomain(d); n != "" {
			deny[n] = struct{}{}
		}
	}
	if f.file != "" {
		if fh, err := os.Open(f.file); err == nil {
			ParseBlocklist(fh, deny, maxFilterEntries)
			fh.Close()
		}
	}
	f.mu.Lock()
	f.denySet = deny
	f.allowSet = allow
	f.mu.Unlock()
}

// Match returns true if name (or any of its parent domains) is blocked and not
// explicitly allowed. When blocked, it increments the counters.
func (f *DomainFilter) Match(name string) bool {
	name = NormalizeDomain(name)
	if name == "" {
		return false
	}
	f.mu.RLock()
	allow, deny := f.allowSet, f.denySet
	f.mu.RUnlock()
	if len(deny) == 0 {
		return false
	}
	if matchesSet(name, allow) {
		return false
	}
	if !matchesSet(name, deny) {
		return false
	}
	f.statMu.Lock()
	f.total++
	if _, ok := f.perDomain[name]; ok || len(f.perDomain) < maxTrackedTop {
		f.perDomain[name]++
	}
	f.statMu.Unlock()
	return true
}

func (f *DomainFilter) Stats() (rules int, blocked uint64, top []BlockedCount) {
	f.mu.RLock()
	rules = len(f.denySet)
	f.mu.RUnlock()

	f.statMu.Lock()
	blocked = f.total
	top = make([]BlockedCount, 0, len(f.perDomain))
	for d, c := range f.perDomain {
		top = append(top, BlockedCount{Domain: d, Count: c})
	}
	f.statMu.Unlock()

	sort.Slice(top, func(i, j int) bool {
		if top[i].Count != top[j].Count {
			return top[i].Count > top[j].Count
		}
		return top[i].Domain < top[j].Domain
	})
	if len(top) > 10 {
		top = top[:10]
	}
	return rules, blocked, top
}

func matchesSet(name string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	cur := name
	for {
		if _, ok := set[cur]; ok {
			return true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 {
			return false
		}
		cur = cur[dot+1:]
	}
}

// ParseBlocklist parses hosts files ("0.0.0.0 bad.com"), Adblock rules
// ("||bad.com^"), and plain domain-per-line lists into dst up to limit entries.
func ParseBlocklist(r io.Reader, dst map[string]struct{}, limit int) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 16<<10), 256<<10)
	for sc.Scan() {
		if limit > 0 && len(dst) >= limit {
			return
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '!' || strings.HasPrefix(line, "@@") {
			continue
		}
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		var raw string
		if strings.HasPrefix(line, "||") {
			s := line[2:]
			if i := strings.IndexAny(s, "^/$"); i >= 0 {
				s = s[:i]
			}
			raw = s
		} else {
			fields := strings.Fields(line)
			switch len(fields) {
			case 0:
				continue
			case 1:
				raw = fields[0]
			default:
				if fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::" || fields[0] == "::1" {
					raw = fields[1]
				} else {
					continue
				}
			}
		}
		if d := NormalizeDomain(raw); d != "" && d != "localhost" && d != "localhost.localdomain" && !strings.HasSuffix(d, ".local") {
			dst[d] = struct{}{}
		}
	}
}

// NormalizeDomain cleans and validates a domain name for blocklist matching.
func NormalizeDomain(s string) string {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if len(s) < 3 || len(s) > 253 || !strings.Contains(s, ".") {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_'
		if !ok {
			return ""
		}
	}
	if s[0] == '.' || s[len(s)-1] == '.' || strings.Contains(s, "..") {
		return ""
	}
	return s
}
