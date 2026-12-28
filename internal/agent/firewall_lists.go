package agent

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

// errListSettingsChanged ends a refresh whose lists are no longer the chosen
// ones. The chosen ones are fetched next.
var errListSettingsChanged = errors.New("the list settings changed during the refresh")

// Keep the generated base for comparisons and for a retry without elements.
// nft -f commits the whole file atomically. A separate check of that same
// batch would parse and transfer all its elements a second time.
func (a *Agent) installFirewall(c *config.Config, base string, check bool) error {
	var t4, t6, c4, c6 []string
	var threatWarning, countryWarning string
	threat, country := c.Firewall.ThreatFeeds.Enabled, gen.CountryBlocking(c)
	if threat {
		t4, t6, threatWarning = a.cachedThreatSets()
	}
	if country {
		var err error
		c4, c6, err = a.countryBlocks(c.Firewall.Countries.Codes)
		if err != nil && !a.sys.DryRun() {
			countryWarning = "Country lists unavailable: " + err.Error()
		}
	}
	expanded := len(t4)+len(t6)+len(c4)+len(c6) > 0
	load := func(data []byte, validate bool) error {
		if err := a.sys.WriteFile(gen.NftPath, data, 0o600); err != nil {
			// The error names a temporary file, a new one each time. Without
			// it the same failure reads the same and is reported once.
			var pe *os.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			return fmt.Errorf("write %s: %w", gen.NftPath, err)
		}
		if validate {
			if _, err := a.sys.Run("nft", "-c", "-f", gen.NftPath); err != nil {
				return fmt.Errorf("firewall check failed: %w", err)
			}
		}
		if _, err := a.sys.Run("nft", "-f", gen.NftPath); err != nil {
			return fmt.Errorf("firewall load failed: %w", err)
		}
		return nil
	}
	var fallback string
	if expanded {
		var b bytes.Buffer
		b.WriteString(base)
		b.WriteByte('\n')
		setElements(&b, "threat_v4", "threat_v6", t4, t6)
		setElements(&b, "country_v4", "country_v6", c4, c6)
		if err := load(b.Bytes(), false); err != nil {
			if retry := load([]byte(base), false); retry != nil {
				return fmt.Errorf("with lists: %v; base rules: %w", err, retry)
			}
			fallback = "Firewall loaded without address lists: " + err.Error()
			t4, t6, c4, c6 = nil, nil, nil, nil
		}
	} else if err := load([]byte(base), check); err != nil {
		return err
	}

	// Record only the lists that actually reached the kernel. A fallback
	// covers both features but represents one failure in the event log.
	if country {
		a.countryLoaded(c.Firewall.Countries, len(c4), len(c6))
		a.country.mu.Lock()
		a.country.loadErr = listWarnings(fallback, countryWarning)
		a.country.mu.Unlock()
	}
	if threat {
		a.threatFeeds.mu.Lock()
		a.threatFeeds.ipv4, a.threatFeeds.ipv6 = len(t4), len(t6)
		a.threatFeeds.loadErr = listWarnings(fallback, threatWarning)
		a.threatFeeds.mu.Unlock()
	}
	warning := listWarnings(fallback, countryWarning, threatWarning)
	if warning != "" && warning != a.listWarning {
		a.events.Add(LevelWarn, "%s", warning)
	}
	a.listWarning = warning
	return nil
}

func listWarnings(messages ...string) string {
	var out []string
	for _, s := range messages {
		if s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, ". ")
}

// The two files are written separately. Keep every valid line, even
// when its sibling file is missing. Empty files are valid with no feeds.
func (a *Agent) cachedThreatSets() ([]string, []string, string) {
	var lists [2][]string
	var missing, invalid int
	var absent string
	var warnings []string
	for i, path := range []string{threatV4StorePath, threatV6StorePath} {
		raw, err := a.sys.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			missing++
			absent = path
			continue
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("Cannot read %s: %v", path, err))
			continue
		}
		for line := range strings.Lines(string(raw)) {
			token := strings.TrimSpace(line)
			if token == "" {
				continue
			}
			p, ok := parseSafeThreatPrefix(token)
			if !ok || p.Addr().Is4() != (i == 0) || len(lists[i]) >= maxThreatIPs {
				invalid++
				continue
			}
			lists[i] = append(lists[i], formatThreatPrefix(p))
		}
	}
	if missing == 1 {
		warnings = append(warnings, "Missing threat cache: "+absent)
	}
	if invalid > 0 {
		warnings = append(warnings, fmt.Sprintf("Threat cache entries skipped: %d", invalid))
	}
	return lists[0], lists[1], strings.Join(warnings, ". ")
}
