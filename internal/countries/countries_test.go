package countries

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
	"time"
)

func TestWriteRead(t *testing.T) {
	in := &Lists{
		Version: "4.2.2",
		Date:    time.Date(2026, 12, 21, 8, 55, 22, 0, time.UTC),
		V4:      map[string][]string{"DE": {"5.1.0.0/16", "31.0.0.0/16"}, "JP": {"1.0.16.0/20"}},
		V6:      map[string][]string{"DE": {"2a00:1000::/26"}, "KP": {"2400:f400::/32"}},
	}
	var b bytes.Buffer
	if err := in.Write(&b); err != nil {
		t.Fatal(err)
	}
	all, err := Read(bytes.NewReader(b.Bytes()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if all.Version != "4.2.2" || !all.Date.Equal(in.Date) || strings.Join(all.Codes, ",") != "DE,JP,KP" ||
		strings.Join(all.V4["DE"], ",") != "5.1.0.0/16,31.0.0.0/16" || strings.Join(all.V6["KP"], ",") != "2400:f400::/32" {
		t.Fatalf("read back %+v", all)
	}
	// Only the countries asked for are kept, but every code is listed.
	some, err := Read(bytes.NewReader(b.Bytes()), func(c string) bool { return c == "JP" })
	if err != nil {
		t.Fatal(err)
	}
	if len(some.V4) != 1 || len(some.V6) != 0 || len(some.Codes) != 3 {
		t.Fatalf("read JP alone as %+v", some)
	}
}

func TestReadRefusesOtherFiles(t *testing.T) {
	gz := func(s string) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		return b.Bytes()
	}
	for name, data := range map[string][]byte{
		"not gzip":   []byte("# IPNova 1 2026-12-21T00:00:00Z\n"),
		"no header":  gz("DE 4 5.1.0.0/16\n"),
		"bad date":   gz("# IPNova 1 yesterday\n"),
		"bad code":   gz("# IPNova 1 2026-12-21T00:00:00Z\nDEU 4 5.1.0.0/16\n"),
		"bad family": gz("# IPNova 1 2026-12-21T00:00:00Z\nDE 5 5.1.0.0/16\n"),
	} {
		if _, err := Read(bytes.NewReader(data), nil); err == nil {
			t.Errorf("%s: read without an error", name)
		}
	}
}

func TestParseSumsMetaList(t *testing.T) {
	sums := ParseSums(strings.NewReader(strings.Repeat("a", 64) + "  country/ipv4/DE.txt\n" + strings.Repeat("b", 64) + " *meta.json\nshort  x\n"))
	if len(sums) != 2 || sums["meta.json"] == "" {
		t.Fatalf("sums %v", sums)
	}
	m, date, err := ParseMeta([]byte(`{"version":"4.2.2","generated_at":"2026-12-21T08:55:22+00:00","countries":{"DE":{"ipv4_cidrs":2,"ipv6_cidrs":1}}}`))
	if err != nil || m.Countries["DE"].IPv4 != 2 || date.Year() != 2026 {
		t.Fatalf("meta %+v %v %v", m, date, err)
	}
	if !m.RegistryOnly() {
		t.Error("lists with no build notes counted as mixed")
	}
	// Up to IPNova 4.2.2 the seven Asia-Pacific regions came from its
	// BGP-refined lists, which use RIPEstat data.
	old, _, err := ParseMeta([]byte(`{"version":"4.2.2","generated_at":"2026-12-21T08:55:22+00:00","build":{"apac_ipv4_from_ipnova":["CN"]},"countries":{"DE":{}}}`))
	if err != nil || old.RegistryOnly() {
		t.Errorf("4.2.2 lists counted as registry data only: %v", err)
	}
	if _, _, err := ParseMeta([]byte(`{"version":"4 2","generated_at":"2026-12-21T08:55:22Z","countries":{"DE":{}}}`)); err == nil {
		t.Error("a version with a space was taken")
	}
	if l := ParseList(strings.NewReader("# IPNova\n5.1.0.0/16\n\n 31.0.0.0/16 \n")); strings.Join(l, ",") != "5.1.0.0/16,31.0.0.0/16" {
		t.Errorf("list %v", l)
	}
}
