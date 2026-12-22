package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gatenova/internal/countries"
)

// write lays out a copy of IPNova's data branch with one list, signed.
func write(t *testing.T, k ed25519.PrivateKey) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"meta.json":           `{"version":"4.4.0","generated_at":"2026-12-22T16:45:20Z","build":{"canary_cidrs":7},"countries":{"KP":{"ipv4_cidrs":1,"ipv6_cidrs":0}}}`,
		"country/ipv4/KP.txt": "175.45.176.0/22\n",
	}
	var sums strings.Builder
	for name, body := range files {
		p := filepath.Join(dir, name)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256([]byte(body))
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(s[:]), name)
	}
	_ = os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0o644)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(k, []byte(sums.String())))
	_ = os.WriteFile(filepath.Join(dir, countries.SigName), []byte(sig+"\n"), 0o644)
	return dir
}

// The image carries lists only from a copy IPNova signed.
func TestBuildNeedsIPNovaSignature(t *testing.T) {
	k := ed25519.NewKeyFromSeed([]byte("gatenova test key, not for use!!"))
	defer countries.TrustKeys(k.Public().(ed25519.PublicKey))()
	dir := write(t, k)
	out := filepath.Join(t.TempDir(), "countries.txt.gz")
	if err := build(dir, out); err != nil {
		t.Fatalf("signed copy: %v", err)
	}
	other := write(t, ed25519.NewKeyFromSeed(make([]byte, 32)))
	if err := build(other, out); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Errorf("signed by another key: %v", err)
	}
	_ = os.Remove(filepath.Join(dir, countries.SigName))
	if err := build(dir, out); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("no signature: %v", err)
	}
}
