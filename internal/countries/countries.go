// Package countries reads and writes the country address lists behind
// country blocking. They come from IPNova (github.com/harryheros/ipnova),
// built from the regional internet registries' delegation files: each list
// holds the address blocks registered in a country, which is not always
// where they are used. The data is IPNova's, under CC BY-NC-SA 4.0 (see
// THIRD_PARTY_NOTICES.md); it is built into the image, never into this
// repository.
//
// A GateNova image carries every country's lists in one gzip file:
//
//	# IPNova 4.2.2 2026-12-21T08:55:22Z
//	AD 4 31.3.48.0/21 46.172.224.0/19 …
//	AD 6 2a02:8060::/31 …
package countries

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
)

// SnapshotPath is where the image keeps the lists of the GateNova version
// it was built as.
const SnapshotPath = "/usr/share/gatenova/countries.txt.gz"

// maxText is the most a file of lists may unpack to: every country's lists
// together are about 5 MB.
const maxText = 64 << 20

var reCode = regexp.MustCompile(`^[A-Z]{2}$`)

// Lists is a version of IPNova's lists, of every country in it or of some.
type Lists struct {
	Version string    // IPNova's version, e.g. 4.2.2
	Date    time.Time // when IPNova built them
	Codes   []string  // every country the file has, sorted
	// V4 and V6 are the lists of the countries that were asked for.
	V4, V6 map[string][]string
}

// Read reads a file of lists, keeping the lists of the countries want
// accepts (all of them when want is nil).
func Read(r io.Reader, want func(code string) bool) (*Lists, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("country lists: %w", err)
	}
	defer zr.Close()
	br := bufio.NewReaderSize(io.LimitReader(zr, maxText), 64<<10)
	l := &Lists{V4: map[string][]string{}, V6: map[string][]string{}}
	head, err := br.ReadString('\n')
	f := strings.Fields(head)
	if err != nil || len(f) != 4 || f[0] != "#" || f[1] != "IPNova" {
		return nil, errors.New("country lists: not a file of IPNova lists")
	}
	l.Version = f[2]
	if l.Date, err = time.Parse(time.RFC3339, f[3]); err != nil {
		return nil, fmt.Errorf("country lists: bad date %q", f[3])
	}
	seen := map[string]bool{}
	for {
		line, err := br.ReadString('\n')
		if line = strings.TrimSuffix(line, "\n"); line != "" {
			code, rest, _ := strings.Cut(line, " ")
			fam, list, _ := strings.Cut(rest, " ")
			if !reCode.MatchString(code) || (fam != "4" && fam != "6") {
				return nil, fmt.Errorf("country lists: bad line %.20q", line)
			}
			if !seen[code] {
				seen[code] = true
				l.Codes = append(l.Codes, code)
			}
			if want == nil || want(code) {
				if fam == "4" {
					l.V4[code] = strings.Fields(list)
				} else {
					l.V6[code] = strings.Fields(list)
				}
			}
		}
		if err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("country lists: %w", err)
		}
	}
	sort.Strings(l.Codes)
	return l, nil
}

// Write writes the lists, gzipped, in the form Read reads.
func (l *Lists) Write(w io.Writer) error {
	zw, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	bw := bufio.NewWriter(zw)
	fmt.Fprintf(bw, "# IPNova %s %s\n", l.Version, l.Date.UTC().Format(time.RFC3339))
	codes := map[string]bool{}
	for c := range l.V4 {
		codes[c] = true
	}
	for c := range l.V6 {
		codes[c] = true
	}
	sorted := make([]string, 0, len(codes))
	for c := range codes {
		sorted = append(sorted, c)
	}
	sort.Strings(sorted)
	for _, c := range sorted {
		if v := l.V4[c]; len(v) > 0 {
			fmt.Fprintf(bw, "%s 4 %s\n", c, strings.Join(v, " "))
		}
		if v := l.V6[c]; len(v) > 0 {
			fmt.Fprintf(bw, "%s 6 %s\n", c, strings.Join(v, " "))
		}
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	return zw.Close()
}

// Meta is what GateNova reads from IPNova's meta.json.
type Meta struct {
	Version   string `json:"version"`
	Generated string `json:"generated_at"`
	Countries map[string]struct {
		IPv4 int `json:"ipv4_cidrs"`
		IPv6 int `json:"ipv6_cidrs"`
	} `json:"countries"`
	Build map[string]json.RawMessage `json:"build"`
}

// RegistryOnly reports whether the lists hold registry data only. Up to
// IPNova 4.2.2 the IPv4 of seven Asia-Pacific regions came from its
// BGP-refined lists, which use RIPEstat data that cannot be licensed for
// business use; GateNova takes no such lists.
func (m *Meta) RegistryOnly() bool {
	_, mixed := m.Build["apac_ipv4_from_ipnova"]
	return !mixed
}

// ParseMeta reads meta.json.
func ParseMeta(b []byte) (*Meta, time.Time, error) {
	var m Meta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, time.Time{}, fmt.Errorf("meta.json: %w", err)
	}
	date, err := time.Parse(time.RFC3339, m.Generated)
	if err != nil || m.Version == "" || strings.ContainsAny(m.Version, " \t\r\n") || len(m.Countries) == 0 {
		return nil, time.Time{}, errors.New("meta.json: no version, date or countries")
	}
	return &m, date, nil
}

// ParseSums reads a SHA256SUMS file: file name to checksum.
func ParseSums(r io.Reader) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		// "<sum>  <name>", or "<sum> *<name>" for a file read as binary
		sum, rest, _ := strings.Cut(sc.Text(), " ")
		if len(sum) == 64 && len(rest) > 1 && (rest[0] == ' ' || rest[0] == '*') {
			out[rest[1:]] = strings.ToLower(sum)
		}
	}
	return out
}

// ParseList reads one of IPNova's plain lists: a CIDR block per line, and
// comment lines starting with #.
func ParseList(r io.Reader) []string {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if s := strings.TrimSpace(sc.Text()); s != "" && !strings.HasPrefix(s, "#") {
			out = append(out, s)
		}
	}
	return out
}
