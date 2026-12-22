package api

import (
	"bytes"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditLogPersistFilterAndCap(t *testing.T) {
	dir := t.TempDir()
	al := newAuditLog(dir)
	al.record(AuditEntry{User: "admin", Role: RoleAdmin, IP: "192.168.1.10", Via: "web", Action: "login", Outcome: "ok"})
	al.record(AuditEntry{User: "alice", Role: RoleAdmin, IP: "192.168.1.20", Via: "ssh", Action: "ssh_login", Outcome: "ok", Detail: "public key"})
	al.record(AuditEntry{User: "bob", IP: "192.168.1.30", Via: "web", Action: "login", Outcome: "denied", Detail: "bad password"})

	// Reload from disk and verify newest-first order + query filter.
	al2 := newAuditLog(dir)
	got := al2.list(10, "")
	if len(got) != 3 || got[0].User != "bob" || got[2].User != "admin" {
		t.Fatalf("unexpected persisted audit entries: %+v", got)
	}
	sshOnly := al2.list(10, "ssh_login")
	if len(sshOnly) != 1 || sshOnly[0].User != "alice" {
		t.Fatalf("expected 1 ssh_login entry, got %+v", sshOnly)
	}
}

// An entry that cannot be written to disk is still listed and still goes
// to the journal (and from there to remote syslog), and the failure is
// reported until a write works again.
func TestAuditLogReportsWriteFailure(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "state")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil { // a file where the directory should be
		t.Fatal(err)
	}
	var journal bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&journal, nil)))
	defer slog.SetDefault(prev)

	al := newAuditLog(blocker)
	al.record(AuditEntry{User: "admin", Action: "login"})
	if len(al.list(10, "")) != 1 || al.unsaved() == "" {
		t.Fatalf("listed %d, unsaved %q", len(al.list(10, "")), al.unsaved())
	}
	if !strings.Contains(journal.String(), "action=login") || !strings.Contains(journal.String(), "audit log not saved") {
		t.Errorf("journal: %s", journal.String())
	}
	_ = os.Remove(blocker)
	al.record(AuditEntry{User: "admin", Action: "logout"})
	if al.unsaved() != "" {
		t.Errorf("still reported after a write worked: %q", al.unsaved())
	}
}

// Every handler reads exactly one JSON value within its size limit: a
// second value or trailing text is refused, and so is a body over the
// limit, with 413 rather than a confusing error about the cut-off JSON.
// Unknown fields are allowed: pages send back read-only fields they were
// given (has_token), and a page from before an update may still be open.
func TestDecodeOneValueWithinLimit(t *testing.T) {
	for _, c := range []struct {
		body string
		code int // 0: accepted
	}{
		{`{"name":"a"}`, 0},
		{"{\"name\":\"a\"}\n", 0},
		{`{"name":"a","has_token":true}`, 0},
		{`{"name":"a"}{"name":"b"}`, 400},
		{`{"name":"a"} x`, 400},
		{`{"name":"` + strings.Repeat("a", 5000) + `"}`, 413},
	} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(c.body))
		w := httptest.NewRecorder()
		var v struct{ Name string }
		ok := decode(w, r, &v)
		if c.code == 0 && (!ok || v.Name != "a") || c.code != 0 && (ok || w.Code != c.code) {
			t.Errorf("%.40q: ok=%v code=%d, want %d", c.body, ok, w.Code, c.code)
		}
	}
}
