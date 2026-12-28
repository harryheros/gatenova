package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/countries"
	"gatenova/internal/gen"
)

// Country blocking: the address blocks registered in the chosen countries
// (IPNova's lists, see internal/countries) go into the country_v4 and
// country_v6 sets, which the WAN guard and the forward chain check.
//
// Every image carries all countries' lists as they were when it was built.
// With updates on, GateNova checks once a day for newer lists and keeps
// those of the chosen countries in countryOnlinePath; for each country the
// newer copy of the two is used.

const (
	countryOnlinePath = StateDir + "/countries.txt.gz"
	maxCountrySums    = 1 << 20
	maxCountryMeta    = 4 << 20
	maxCountryList    = 8 << 20
)

// countryMirrors are where IPNova's lists are fetched from, in order: a
// CDN first, which more networks can reach than GitHub itself.
var countryMirrors = []string{
	"https://cdn.jsdelivr.net/gh/harryheros/ipnova@data/",
	"https://raw.githubusercontent.com/harryheros/ipnova/data/",
}

// CountryInfo is the live status returned by /v1/firewall/countries.
type CountryInfo struct {
	Enabled bool `json:"enabled"`
	// Available are the countries the lists have.
	Available []string `json:"available"`
	// Version and Date are IPNova's, of the oldest copy in use (of the
	// built-in lists while country blocking is off).
	Version string    `json:"version,omitempty"`
	Date    time.Time `json:"date,omitzero"`
	Online  bool      `json:"online"`
	IPv4    int       `json:"ipv4"`
	IPv6    int       `json:"ipv6"`
	// Missing are chosen countries no list has.
	Missing []string  `json:"missing,omitempty"`
	Blocked uint64    `json:"blocked"`
	Checked time.Time `json:"checked,omitzero"`
	Error   string    `json:"error,omitempty"`
	// Inbound: what the settings let in from the internet (gen.InboundAllowed).
	// Empty: what country blocking stops coming in would be dropped anyway.
	Inbound []string `json:"inbound"`
}

type countryState struct {
	mu   sync.Mutex
	key  string // the countries and mode in the sets
	ipv4 int
	ipv6 int
	// snapshot: the built-in lists' version, date and countries, read once.
	snapRead bool
	snapVer  string
	snapDate time.Time
	codes    []string
	checked  time.Time
	nextTry  time.Time
	failures int
	lastErr  string
	loadErr  string
	busy     bool
	// idx: every country's ranges, for the log, built the first time it
	// is asked for; idxNext: when to try again after the lists failed.
	idx     *countries.Index
	idxNext time.Time
}

// countrySelection is the lists of the chosen countries.
type countrySelection struct {
	Version string
	Date    time.Time // of the oldest copy in use
	Online  bool      // every chosen country from a download
	V4, V6  map[string][]string
	Missing []string
	from    map[string]time.Time // the date of each country's copy
}

func (s *countrySelection) count() (n4, n6 int) {
	for _, l := range s.V4 {
		n4 += len(l)
	}
	for _, l := range s.V6 {
		n6 += len(l)
	}
	return n4, n6
}

// selectCountries takes each chosen country's lists from whichever copy is
// newer, leaving out blocks that must never be blocked.
func selectCountries(snap, online *countries.Lists, codes []string) *countrySelection {
	sel := &countrySelection{V4: map[string][]string{}, V6: map[string][]string{}, from: map[string]time.Time{}}
	has := func(l *countries.Lists, c string) bool { return l != nil && (len(l.V4[c]) > 0 || len(l.V6[c]) > 0) }
	allOnline := len(codes) > 0
	for _, c := range codes {
		src := snap
		if has(online, c) && (!has(snap, c) || online.Date.After(snap.Date)) {
			src = online
		}
		if !has(src, c) {
			sel.Missing = append(sel.Missing, c)
			continue
		}
		allOnline = allOnline && src == online
		sel.V4[c] = safeCountryBlocks(src.V4[c])
		sel.V6[c] = safeCountryBlocks(src.V6[c])
		sel.from[c] = src.Date
		if sel.Date.IsZero() || src.Date.Before(sel.Date) {
			sel.Date, sel.Version = src.Date, src.Version
		}
	}
	sel.Online = allOnline && len(sel.from) > 0
	return sel
}

// safeCountryBlocks keeps the blocks that are safe to block: registered
// space is never private or local, so a list that says otherwise is wrong
// there.
func safeCountryBlocks(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" {
			continue
		}
		p = p.Masked()
		if (p.Addr().Is4() && p.Bits() < 4) || (p.Addr().Is6() && p.Bits() < 12) {
			continue
		}
		safe := true
		for _, prot := range protectedThreatPrefixes {
			if p.Overlaps(prot) {
				safe = false
				break
			}
		}
		if safe {
			out = append(out, p.String())
		}
	}
	return out
}

// setScript empties two sets and fills them, in one nft run.
func setScript(set4, set6 string, v4, v6 []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "flush set inet gatenova %s\nflush set inet gatenova %s\n", set4, set6)
	setElements(&b, set4, set6, v4, v6)
	return b.String()
}

func setElements(b io.Writer, set4, set6 string, v4, v6 []string) {
	for _, s := range []struct {
		name  string
		items []string
	}{{set4, v4}, {set6, v6}} {
		for i := 0; i < len(s.items); i += threatBatchSize {
			end := min(i+threatBatchSize, len(s.items))
			fmt.Fprintf(b, "add element inet gatenova %s { %s }\n", s.name, strings.Join(s.items[i:end], ", "))
		}
	}
}

func countryKey(cb config.Countries) string {
	return string(cb.Mode) + ":" + strings.Join(cb.Codes, ",")
}

// readCountries reads the chosen countries' lists from the built-in copy
// and the last download.
func (a *Agent) readCountries(codes []string) (*countrySelection, error) {
	want := map[string]bool{}
	for _, c := range codes {
		want[c] = true
	}
	read := func(path string) (*countries.Lists, error) {
		b, err := a.sys.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return countries.Read(bytes.NewReader(b), func(c string) bool { return want[c] })
	}
	snap, _ := read(countries.SnapshotPath)
	online, _ := read(countryOnlinePath)
	if snap == nil && online == nil {
		return nil, errors.New("this GateNova build has no country lists")
	}
	if snap != nil {
		a.noteSnapshot(snap)
	}
	return selectCountries(snap, online, codes), nil
}

// noteSnapshot keeps what the status shows of the built-in lists.
func (a *Agent) noteSnapshot(l *countries.Lists) {
	a.country.mu.Lock()
	defer a.country.mu.Unlock()
	a.country.snapRead = true
	a.country.snapVer, a.country.snapDate, a.country.codes = l.Version, l.Date, l.Codes
}

func (a *Agent) countryBlocks(codes []string) (v4, v6 []string, err error) {
	sel, err := a.readCountries(codes)
	if err != nil {
		return nil, nil, err
	}
	for _, code := range codes {
		v4 = append(v4, sel.V4[code]...)
		v6 = append(v6, sel.V6[code]...)
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6, nil
}

func (a *Agent) countryLoaded(cb config.Countries, n4, n6 int) {
	a.country.mu.Lock()
	defer a.country.mu.Unlock()
	a.country.key = countryKey(cb)
	a.country.ipv4, a.country.ipv6 = n4, n6
	a.country.loadErr = ""
}

func (a *Agent) countryLoadError(err error) error {
	err = fmt.Errorf("The country lists could not be loaded: %w", err)
	a.country.mu.Lock()
	changed := a.country.loadErr != err.Error()
	a.country.loadErr = err.Error()
	a.country.mu.Unlock()
	if changed {
		a.events.Add(LevelWarn, "%v", err)
	}
	return err
}

// Refresh only the sets when the table itself has not changed.
func (a *Agent) loadCountrySets(cfg *config.Config) error {
	if a.sys.DryRun() || cfg == nil || !gen.CountryBlocking(cfg) {
		return nil
	}
	cb := cfg.Firewall.Countries
	v4, v6, err := a.countryBlocks(cb.Codes)
	if err == nil {
		_, err = a.sys.RunStdin(setScript("country_v4", "country_v6", v4, v6), "nft", "-f", "-")
	}
	if err != nil {
		return a.countryLoadError(err)
	}
	a.countryLoaded(cb, len(v4), len(v6))
	return nil
}

// applyCountries follows a change of settings: other countries are loaded
// into the sets, and with updates on, newer lists are looked for.
func (a *Agent) applyCountries(cfg *config.Config) {
	if !gen.CountryBlocking(cfg) {
		a.country.mu.Lock()
		a.country.key, a.country.ipv4, a.country.ipv6 = "", 0, 0
		a.country.loadErr = ""
		a.country.lastErr, a.country.nextTry, a.country.failures = "", time.Time{}, 0
		a.country.mu.Unlock()
		return
	}
	cb := cfg.Firewall.Countries
	a.country.mu.Lock()
	changed := a.country.key != countryKey(cb)
	a.country.mu.Unlock()
	if changed {
		_ = a.loadCountrySets(cfg) // A list error is reported separately from the configuration.
	}
	a.country.mu.Lock()
	if !cb.Update {
		a.country.nextTry = time.Time{}
	} else if changed || a.country.nextTry.IsZero() {
		a.country.nextTry = time.Now()
	}
	a.country.mu.Unlock()
}

func (a *Agent) countryLoop() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for now := range t.C {
		a.mu.Lock()
		on := a.running != nil && gen.CountryBlocking(a.running) && a.running.Firewall.Countries.Update
		a.mu.Unlock()
		a.country.mu.Lock()
		due := !a.country.nextTry.IsZero() && !now.Before(a.country.nextTry)
		a.country.mu.Unlock()
		if on && due {
			_, _ = a.RefreshCountries()
		}
	}
}

// RefreshCountries looks for newer lists of the chosen countries and loads
// them. Without updates on it only loads the lists GateNova has.
func (a *Agent) RefreshCountries() (*CountryInfo, error) {
	a.mu.Lock()
	cfg := a.running.Clone()
	a.mu.Unlock()
	if !gen.CountryBlocking(cfg) || a.sys.DryRun() {
		a.country.mu.Lock()
		a.country.checked = time.Now()
		a.country.mu.Unlock()
		return a.CountryStatus(), nil
	}
	cb := cfg.Firewall.Countries
	if !cb.Update {
		err := a.refreshCountrySets(cfg, nil)
		return a.CountryStatus(), err
	}
	a.country.mu.Lock()
	if a.country.busy {
		a.country.mu.Unlock()
		return a.CountryStatus(), nil
	}
	a.country.busy = true
	a.country.mu.Unlock()
	defer func() {
		a.country.mu.Lock()
		a.country.busy = false
		a.country.mu.Unlock()
	}()

	have, err := a.readCountries(cb.Codes)
	if err != nil {
		have = selectCountries(nil, nil, cb.Codes)
	}
	mirrors := countryMirrors
	if cb.Mirror != "" {
		mirrors = []string{cb.Mirror}
	}
	hc := &http.Client{Timeout: 60 * time.Second, CheckRedirect: safeBlocklistRedirect}
	var errs []string
	for _, base := range mirrors {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		l, ferr := fetchCountries(ctx, hc, base, "GateNova/"+a.Version, cb.Codes, have)
		cancel()
		if ferr != nil {
			errs = append(errs, feedHost(base)+": "+ferr.Error())
			continue
		}
		if err := a.refreshCountrySets(cfg, l); err != nil {
			if !errors.Is(err, errListSettingsChanged) {
				// Not every minute: each attempt may download the lists.
				a.country.mu.Lock()
				a.country.failures++
				a.country.nextTry = time.Now().Add(threatRetryDelay(a.country.failures))
				a.country.mu.Unlock()
			}
			return a.CountryStatus(), err
		}
		if l != nil {
			a.events.Add(LevelInfo, "Country lists updated to IPNova %s (%s)", l.Version, l.Date.Format("2006-01-02"))
		}
		a.country.mu.Lock()
		a.country.checked = time.Now()
		a.country.failures = 0
		a.country.nextTry = time.Now().Add(24 * time.Hour)
		if l != nil || a.country.key != "" {
			a.country.lastErr = ""
		}
		a.country.mu.Unlock()
		return a.CountryStatus(), nil
	}
	msg := strings.Join(errs, "; ")
	a.country.mu.Lock()
	a.country.failures++
	a.country.nextTry = time.Now().Add(threatRetryDelay(a.country.failures))
	a.country.lastErr = "Newer lists could not be fetched (" + msg + "). The current ones stay in use."
	a.country.mu.Unlock()
	return a.CountryStatus(), fmt.Errorf("newer country lists could not be fetched: %s", msg)
}

// fetchCountries fetches the chosen countries' lists from a copy of
// IPNova's data branch, when it has newer ones than have. SHA256SUMS must
// carry IPNova's signature, every file must match it and every list its
// count in meta.json; a large list that shrank to less than half is
// refused, so neither a changed nor a damaged copy can open up a country.
// It returns nil when nothing is newer.
func fetchCountries(ctx context.Context, hc *http.Client, base, ua string, codes []string, have *countrySelection) (*countries.Lists, error) {
	get := func(name string, limit int64) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+name, nil)
		if err != nil {
			return nil, errors.New("invalid address")
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return nil, errors.New(unwrapURLErr(err))
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: HTTP %d", name, resp.StatusCode)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(b)) > limit {
			return nil, fmt.Errorf("%s is too large", name)
		}
		return b, nil
	}
	raw, err := get("SHA256SUMS", maxCountrySums)
	if err != nil {
		return nil, err
	}
	sig, err := get(countries.SigName, 1024)
	if err != nil {
		return nil, fmt.Errorf("%w (%v)", countries.ErrNoSignature, err)
	}
	if err := countries.VerifySums(raw, sig); err != nil {
		return nil, err
	}
	sums := countries.ParseSums(bytes.NewReader(raw))
	verified := func(name string, limit int64) ([]byte, error) {
		b, err := get(name, limit)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		if sums[name] != hex.EncodeToString(sum[:]) {
			return nil, fmt.Errorf("%s does not match its checksum", name)
		}
		return b, nil
	}
	mb, err := verified("meta.json", maxCountryMeta)
	if err != nil {
		return nil, err
	}
	meta, date, err := countries.ParseMeta(mb)
	if err != nil {
		return nil, err
	}
	if !meta.RegistryOnly() {
		return nil, fmt.Errorf("IPNova %s lists are not registry data only", meta.Version)
	}
	newer := false
	for _, c := range codes {
		if _, listed := meta.Countries[c]; listed {
			if from, ok := have.from[c]; !ok || from.Before(date) {
				newer = true
			}
		}
	}
	if !newer {
		return nil, nil
	}
	l := &countries.Lists{Version: meta.Version, Date: date, V4: map[string][]string{}, V6: map[string][]string{}}
	for _, c := range codes {
		m, listed := meta.Countries[c]
		if !listed {
			continue
		}
		for _, f := range []struct {
			fam   string
			count int
			old   []string
			into  map[string][]string
		}{{"ipv4", m.IPv4, have.V4[c], l.V4}, {"ipv6", m.IPv6, have.V6[c], l.V6}} {
			var list []string
			if f.count > 0 {
				name := "country/" + f.fam + "/" + c + ".txt"
				b, err := verified(name, maxCountryList)
				if err != nil {
					return nil, err
				}
				if list = countries.ParseList(bytes.NewReader(b)); len(list) != f.count {
					return nil, fmt.Errorf("%s has %d blocks, meta.json says %d", name, len(list), f.count)
				}
			}
			// Small lists come and go; a large one halving is damage.
			if len(f.old) >= 16 && len(list)*2 < len(f.old) {
				return nil, fmt.Errorf("the %s %s list shrank from %d to %d blocks", c, f.fam, len(f.old), len(list))
			}
			if len(list) > 0 {
				f.into[c] = list
			}
		}
	}
	return l, nil
}

// countryChecks are the rule match lookup's country checks.
func countryChecks(sel *countrySelection, cb config.Countries) (in, out func(netip.Addr) string) {
	prefixes := map[string][]netip.Prefix{}
	for c, l := range sel.V4 {
		prefixes[c] = append(prefixes[c], parsePrefixes(l)...)
	}
	for c, l := range sel.V6 {
		prefixes[c] = append(prefixes[c], parsePrefixes(l)...)
	}
	country := func(x netip.Addr) string {
		for c, ps := range prefixes {
			if containsAddr(ps, x) {
				return c
			}
		}
		return ""
	}
	private := parsePrefixes(append(append([]string{}, gen.PrivateSources...), "fc00::/7", "fe80::/10"))
	none := func(netip.Addr) string { return "" }
	if cb.Mode == config.CountryAllow {
		in = func(x netip.Addr) string {
			if country(x) != "" || containsAddr(private, x) {
				return ""
			}
			return "The source address is not registered in a country allowed to connect."
		}
		return in, none
	}
	in = func(x netip.Addr) string {
		if c := country(x); c != "" {
			return "The source address is registered in " + c + ", a blocked country."
		}
		return ""
	}
	out = none
	if cb.Outbound {
		out = func(x netip.Addr) string {
			if c := country(x); c != "" {
				return "The destination address is registered in " + c + ", a blocked country."
			}
			return ""
		}
	}
	return in, out
}

// demoLogSources are the dry run's log sources and the blocks they are in,
// as IPNova 4.3.0 lists them.
var demoLogSources = []struct{ addr, block, cc string }{
	{"89.248.165.50", "89.248.160.0/20", "NL"},
	{"61.177.172.10", "61.128.0.0/10", "CN"},
	{"162.142.125.10", "162.142.124.0/23", "US"},
	{"45.155.205.33", "45.155.204.0/23", "RU"},
	{"193.32.162.9", "193.32.160.0/22", "RO"},
	{"141.98.11.5", "141.98.8.0/22", "LT"},
}

// countryIndex is every country's ranges, read from the built-in lists
// (or, without them, the last download) the first time the log shows
// countries, and kept: about 3 MiB.
func (a *Agent) countryIndex() *countries.Index {
	a.country.mu.Lock()
	defer a.country.mu.Unlock()
	if a.country.idx != nil || time.Now().Before(a.country.idxNext) {
		return a.country.idx
	}
	var l *countries.Lists
	if a.sys.DryRun() {
		l = &countries.Lists{V4: map[string][]string{}, V6: map[string][]string{}}
		for _, s := range demoLogSources {
			l.V4[s.cc] = append(l.V4[s.cc], s.block)
		}
	} else {
		for _, path := range []string{countries.SnapshotPath, countryOnlinePath} {
			if b, err := a.sys.ReadFile(path); err == nil {
				if l, err = countries.Read(bytes.NewReader(b), nil); err == nil {
					break
				}
			}
		}
	}
	if l == nil {
		a.country.idxNext = time.Now().Add(10 * time.Minute)
		return nil
	}
	a.country.idx = countries.NewIndex(l)
	return a.country.idx
}

// markCountries notes where each entry's public addresses are registered.
func (a *Agent) markCountries(es []LogEntry) {
	x := a.countryIndex()
	if x == nil {
		return
	}
	cc := func(s string) string {
		if addr, err := netip.ParseAddr(s); err == nil {
			return x.Lookup(addr)
		}
		return ""
	}
	for i := range es {
		es[i].SrcCC, es[i].DstCC = cc(es[i].Src), cc(es[i].Dst)
	}
}

// demoCountries are the countries the dry run offers.
var demoCountries = []string{"AU", "BR", "CA", "CN", "DE", "FR", "GB", "HK", "IN", "IR", "JP", "KP", "KR", "NL", "RU", "SG", "TW", "UA", "US", "VN"}

// CountryStatus returns the country blocking status.
func (a *Agent) CountryStatus() *CountryInfo {
	a.mu.Lock()
	cfg := a.running
	a.mu.Unlock()
	if cfg == nil {
		return &CountryInfo{Available: []string{}}
	}
	return a.countryInfo(cfg)
}

func (a *Agent) countryInfo(cfg *config.Config) *CountryInfo {
	cb := cfg.Firewall.Countries
	on := gen.CountryBlocking(cfg)
	inbound := gen.InboundAllowed(cfg)
	if a.sys.DryRun() {
		info := &CountryInfo{Enabled: on, Available: demoCountries, Version: "4.4.0", Date: time.Date(2026, 12, 22, 16, 45, 20, 0, time.UTC), Inbound: inbound}
		if on {
			info.IPv4, info.IPv6, info.Blocked = 1840*len(cb.Codes), 610*len(cb.Codes), 64
			a.country.mu.Lock()
			info.Checked = a.country.checked
			info.Error = a.country.loadErr
			a.country.mu.Unlock()
		}
		return info
	}
	a.country.mu.Lock()
	read := a.country.snapRead
	a.country.mu.Unlock()
	if !read {
		if b, err := a.sys.ReadFile(countries.SnapshotPath); err == nil {
			if l, err := countries.Read(bytes.NewReader(b), func(string) bool { return false }); err == nil {
				a.noteSnapshot(l)
			}
		}
	}
	a.country.mu.Lock()
	info := &CountryInfo{
		Enabled:   on,
		Available: append([]string{}, a.country.codes...),
		Version:   a.country.snapVer,
		Date:      a.country.snapDate,
		Checked:   a.country.checked,
		Inbound:   inbound,
	}
	if on {
		info.IPv4, info.IPv6, info.Error = a.country.ipv4, a.country.ipv6, listWarnings(a.country.loadErr, a.country.lastErr)
	}
	a.country.mu.Unlock()
	if !on {
		return info
	}
	if sel, err := a.readCountries(cb.Codes); err == nil {
		if !sel.Date.IsZero() {
			info.Version, info.Date = sel.Version, sel.Date
		}
		info.Online, info.Missing = sel.Online, sel.Missing
	} else if info.Error == "" {
		info.Error = "This GateNova build has no country lists."
	}
	st := a.stats.FirewallStats(a.sys, cfg)
	if c, ok := st.System["country"]; ok {
		info.Blocked = c.Packets
	}
	return info
}

// Downloads run without the configuration lock. Serialize only publication
// with table replacement and discard results for a superseded selection.
func (a *Agent) refreshCountrySets(cfg *config.Config, l *countries.Lists) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !gen.CountryBlocking(a.running) || countryKey(cfg.Firewall.Countries) != countryKey(a.running.Firewall.Countries) {
		return errListSettingsChanged
	}
	if l != nil {
		var buf bytes.Buffer
		if err := l.Write(&buf); err != nil {
			return a.countryLoadError(err)
		}
		if err := a.sys.WriteFile(countryOnlinePath, buf.Bytes(), 0o644); err != nil {
			return a.countryLoadError(err)
		}
	}
	return a.loadCountrySets(cfg)
}
