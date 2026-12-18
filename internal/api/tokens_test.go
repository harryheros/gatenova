package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPITokenStoreLifecycle(t *testing.T) {
	dir := t.TempDir()
	ts := newTokenStore(dir)

	item, secret, err := ts.Create("Prometheus", RoleViewer, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, tokenPrefix) || item.Hash != "" || item.Role != RoleViewer {
		t.Fatalf("unexpected token: item=%+v secret=%q", item, secret)
	}

	// Secret must never appear in plaintext on disk.
	rawDisk, err := os.ReadFile(filepath.Join(dir, "tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawDisk), secret) {
		t.Fatal("plaintext API token leaked to tokens.json")
	}

	// Duplicate name rejected.
	if _, _, err := ts.Create("prometheus", RoleAdmin, "admin"); err == nil {
		t.Fatal("expected duplicate token name error")
	}

	// Reload from disk and verify authentication.
	ts2 := newTokenStore(dir)
	acct, ok := ts2.Verify(secret)
	if !ok || acct.Role != RoleViewer || acct.Name != "token:Prometheus" {
		t.Fatalf("verify failed: ok=%v acct=%+v", ok, acct)
	}
	if _, ok := ts2.Verify(secret + "x"); ok {
		t.Fatal("invalid token unexpectedly accepted")
	}

	// Revoke invalidates immediately.
	if _, err := ts2.Revoke(item.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := ts2.Verify(secret); ok {
		t.Fatal("revoked token still accepted")
	}
}
