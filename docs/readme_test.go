// Package docs holds the documentation; this test keeps the README and the
// documents' links working and the README's header and footer in shape.
package docs

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode"
)

const familyLine = "Part of the [Nova family](https://github.com/harryheros)."

var (
	linkRE    = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	imgRE     = regexp.MustCompile(`<img [^>]*src="([^"]+)"`)
	mdLinkRE  = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	schemeRE  = regexp.MustCompile(`^[a-z]+:`)
	headingRE = regexp.MustCompile(`^#{1,6} `)
)

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// slug is GitHub's anchor for a heading.
func slug(heading string) string {
	s := mdLinkRE.ReplaceAllString(heading, "$1")
	s = strings.ToLower(strings.NewReplacer("`", "", "*", "").Replace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteRune('-')
		}
	}
	return b.String()
}

// withoutCode drops fenced code blocks, whose text is not Markdown.
func withoutCode(text string) []string {
	var out []string
	inCode := false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "```") {
			inCode = !inCode
			continue
		}
		if !inCode {
			out = append(out, line)
		}
	}
	return out
}

func anchors(text string) map[string]bool {
	out := map[string]bool{}
	for _, line := range withoutCode(text) {
		if headingRE.MatchString(line) {
			out[slug(strings.TrimSpace(strings.TrimLeft(line, "#")))] = true
		}
	}
	return out
}

func TestReadmeHeaderAndFooter(t *testing.T) {
	readme := readFile(t, "../README.md")
	// Title, a one-line blockquote, then badges: aligned left, as the owner
	// prefers (a centered header was tried and dropped).
	if !strings.HasPrefix(readme, "# GateNova\n\n> ") || strings.Contains(readme, "<div") {
		t.Error("README must open with a left-aligned GateNova header")
	}
	// A static version badge, updated with each release: badges that make
	// shields.io query GitHub on every view showed as broken images on
	// GitHub, while static badges and GitHub's own workflow badges render.
	newest := regexp.MustCompile(`(?m)^## v?(\d+\.\d+\.\d+) \(`).FindStringSubmatch(readFile(t, "../CHANGELOG.md"))
	if newest == nil {
		t.Fatal("no release heading in CHANGELOG.md")
	}
	if !strings.Contains(readme, "img.shields.io/badge/version-v"+newest[1]+"-blue") {
		t.Errorf("the version badge must show v%s, the newest CHANGELOG entry", newest[1])
	}
	if strings.Contains(readme, "img.shields.io/github/") {
		t.Error("no shields.io badge that queries GitHub")
	}
	if !strings.Contains(readme, "https://novaod.com/licensing") {
		t.Error("the License section must say where to ask for a commercial license")
	}
	lines := strings.Split(strings.TrimRight(readme, "\n"), "\n")
	if last := lines[len(lines)-1]; last != familyLine {
		t.Errorf("README must end with the family line, ends with %q", last)
	}
}

// A table reads well when its cells are short and alike in length: one long
// cell widens its column and leaves blank space in every other row. So no
// cell over 60 characters, and in a column whose longest cell is over 30,
// the typical (median) cell is at least 40% of it.
func TestReadmeTablesAreEven(t *testing.T) {
	sep := regexp.MustCompile(`^\|[-|: ]+\|$`)
	var tables [][][]string
	var current [][]string
	for _, line := range append(withoutCode(readFile(t, "../README.md")), "") {
		if !strings.HasPrefix(line, "|") {
			if current != nil {
				tables = append(tables, current)
				current = nil
			}
			continue
		}
		if sep.MatchString(line) {
			continue
		}
		var row []string
		for _, cell := range strings.Split(strings.Trim(strings.TrimSpace(line), "|"), " | ") {
			v := strings.NewReplacer("`", "", "*", "", `\|`, "|").Replace(mdLinkRE.ReplaceAllString(cell, "$1"))
			row = append(row, strings.TrimSpace(v))
		}
		current = append(current, row)
	}
	for _, table := range tables {
		for col := range table[0] {
			var lengths []int
			for _, row := range table[1:] {
				if len(row) == len(table[0]) {
					lengths = append(lengths, len([]rune(row[col])))
				}
			}
			sort.Ints(lengths)
			longest, median := lengths[len(lengths)-1], lengths[len(lengths)/2]
			if longest > 60 || (longest > 30 && float64(median) < 0.4*float64(longest)) {
				t.Errorf("table %v, column %d: cell lengths %v are uneven", table[0], col, lengths)
			}
		}
	}
}

func TestDocumentLinksResolve(t *testing.T) {
	docs, err := filepath.Glob("*.md")
	if err != nil {
		t.Fatal(err)
	}
	top, err := filepath.Glob("../*.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range append(append(top, "../assets/brand/README.md"), docs...) {
		text := readFile(t, doc)
		body := strings.Join(withoutCode(text), "\n")
		var targets []string
		for _, m := range linkRE.FindAllStringSubmatch(body, -1) {
			targets = append(targets, m[1])
		}
		for _, m := range imgRE.FindAllStringSubmatch(body, -1) {
			targets = append(targets, m[1])
		}
		for _, target := range targets {
			if schemeRE.MatchString(target) {
				continue
			}
			file, frag, _ := strings.Cut(target, "#")
			dest := doc
			if file != "" {
				dest = filepath.Join(filepath.Dir(doc), file)
			}
			if _, err := os.Stat(dest); err != nil {
				t.Errorf("%s: link %s: %v", doc, target, err)
				continue
			}
			if frag != "" && strings.HasSuffix(dest, ".md") && !anchors(readFile(t, dest))[frag] {
				t.Errorf("%s: link %s: no heading with that anchor", doc, target)
			}
		}
	}
}

// The README states how many checks the end-to-end tests make; count them.
func TestReadmeCheckCounts(t *testing.T) {
	readme := readFile(t, "../README.md")
	for _, c := range []struct{ script, re, phrase string }{
		{"../test/netns-e2e.sh", `(?m)^\s*check "`, "%d checks in namespaces"},
		{"../test/networkd-check.sh", `(?m)^\s*check "`, "%d checks with systemd-networkd"},
		{"../test/qemu/run.py", `(?m)^\s*check\(`, "%d checks in QEMU"},
		{"../test/qemu/iso.py", `(?m)^\s*check\(`, "%d checks of the ISO"},
	} {
		n := len(regexp.MustCompile(c.re).FindAllString(readFile(t, c.script), -1))
		if want := fmt.Sprintf(c.phrase, n); !strings.Contains(readme, want) {
			t.Errorf("README should say %q (%s)", want, c.script)
		}
	}
}

// Every package compiled into novad's web interface is in the notices.
// Every Go module novad is built with is listed too, at its version.
func TestThirdPartyNoticesListGoModules(t *testing.T) {
	notices := readFile(t, "../THIRD_PARTY_NOTICES.md")
	re := regexp.MustCompile(`(?m)^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]+/\S+)\s+v(\S+)`)
	mods := re.FindAllStringSubmatch(readFile(t, "../go.mod"), -1)
	for _, m := range mods {
		if !strings.Contains(notices, "| "+m[1]+" | "+m[2]+" |") {
			t.Errorf("THIRD_PARTY_NOTICES.md does not list %s %s", m[1], m[2])
		}
	}
	if len(mods) == 0 {
		t.Error("no modules found in go.mod")
	}
}

func TestThirdPartyNoticesListWebPackages(t *testing.T) {
	var pkg struct{ Dependencies map[string]string }
	if err := json.Unmarshal([]byte(readFile(t, "../web/package.json")), &pkg); err != nil {
		t.Fatal(err)
	}
	notices := strings.ToLower(readFile(t, "../THIRD_PARTY_NOTICES.md"))
	names := []string{"svelte"} // the compiler's runtime is in the bundle
	for name := range pkg.Dependencies {
		names = append(names, name)
	}
	for _, name := range names {
		if !strings.Contains(notices, "| "+strings.ToLower(name)+" |") {
			t.Errorf("THIRD_PARTY_NOTICES.md does not list %s", name)
		}
	}
}

// Keep the pinned DNSNova version in Makefile in sync with notices, sources,
// and architecture docs so upgrades never drift silently.
func TestDNSNovaDocsInSync(t *testing.T) {
	mk := readFile(t, "../Makefile")
	m := regexp.MustCompile(`(?m)^DNSNOVA_VERSION\s*\?=\s*(\S+)`).FindStringSubmatch(mk)
	if m == nil {
		t.Fatal("Makefile missing DNSNOVA_VERSION")
	}
	ver := m[1]
	notices := readFile(t, "../THIRD_PARTY_NOTICES.md")
	if !strings.Contains(notices, "DNSNova "+ver) {
		t.Errorf("THIRD_PARTY_NOTICES.md does not list DNSNova %s", ver)
	}
	sources := readFile(t, "SOURCES.md")
	if !strings.Contains(sources, "DNSNova") || !strings.Contains(sources, "v"+ver) {
		t.Errorf("docs/SOURCES.md does not list DNSNova v%s", ver)
	}
	arch := readFile(t, "ARCHITECTURE.md")
	if strings.Contains(arch, "novad dns-proxy") || strings.Contains(arch, "127.0.0.1:5053") {
		t.Error("docs/ARCHITECTURE.md still references retired novad dns-proxy")
	}
}
