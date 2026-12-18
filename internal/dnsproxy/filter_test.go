package dnsproxy

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildQuery(name string) []byte {
	q := make([]byte, headerLen)
	binary.BigEndian.PutUint16(q[0:], 0x1234)
	q[2] = 0x01 // RD
	binary.BigEndian.PutUint16(q[4:], 1)
	for _, lbl := range strings.Split(name, ".") {
		q = append(q, byte(len(lbl)))
		q = append(q, []byte(lbl)...)
	}
	return append(q, 0, 0, 1, 0, 1) // root, A, IN
}

func TestQuestionNameAndDomainFilter(t *testing.T) {
	q := buildQuery("Ads.Tracker.Example.COM")
	name, ok := questionName(q)
	if !ok || name != "ads.tracker.example.com" {
		t.Fatalf("questionName = %q, %v", name, ok)
	}

	dir := t.TempDir()
	bl := filepath.Join(dir, "blocklist.txt")
	content := strings.Join([]string{
		"# comment",
		"! adblock header",
		"0.0.0.0 localhost",
		"0.0.0.0 tracker.example.com # inline comment",
		"||malware.bad.test^",
		"@@||ignored-exception.test^",
		"plain.evil.org",
	}, "\n")
	if err := os.WriteFile(bl, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	f := NewDomainFilter(bl, []string{"custom-deny.net"}, []string{"ok.tracker.example.com"})
	if !f.Match("ads.tracker.example.com") {
		t.Error("expected subdomain of blocked domain to be blocked")
	}
	if !f.Match("malware.bad.test") || !f.Match("plain.evil.org") || !f.Match("sub.custom-deny.net") {
		t.Error("expected parsed hosts/adblock/plain/inline domains to be blocked")
	}
	if f.Match("ok.tracker.example.com") || f.Match("sub.ok.tracker.example.com") {
		t.Error("allowlist override must win over parent blocklist entry")
	}
	if f.Match("clean.example.com") {
		t.Error("unlisted domain must not be blocked")
	}

	rules, blocked, top := f.Stats()
	if rules != 4 || blocked != 4 || len(top) != 4 {
		t.Fatalf("unexpected stats: rules=%d blocked=%d top=%+v", rules, blocked, top)
	}
}
