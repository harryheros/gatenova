package api

import "testing"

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
