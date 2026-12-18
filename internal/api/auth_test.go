package api

import (
	"encoding/base32"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuthFlow(t *testing.T) {
	a := NewAuth(t.TempDir())
	if !a.SetupRequired() {
		t.Fatal("fresh install should need setup")
	}
	if err := a.SetupFirst("alex", "short"); err != ErrWeakPassword {
		t.Errorf("weak password accepted: %v", err)
	}
	if err := a.SetupFirst("Bad Name", "correct horse battery"); err != ErrBadName {
		t.Errorf("bad name accepted: %v", err)
	}
	if err := a.SetupFirst("Alex", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	acct, err := a.Check("ALEX", "correct horse battery", "10.0.0.2") // names ignore case
	if err != nil || acct.Name != "alex" || acct.Role != RoleAdmin {
		t.Fatalf("check: %+v %v", acct, err)
	}
	if _, err := a.Check("bob", "correct horse battery", "10.0.0.9"); err != ErrBadPassword {
		t.Errorf("unknown user: %v", err)
	}
	for i := 0; i < 5; i++ {
		_, _ = a.Check("alex", "wrong", "10.0.0.3")
	}
	if _, err := a.Check("alex", "correct horse battery", "10.0.0.3"); err != ErrLocked {
		t.Errorf("expected lockout after 5 failures, got %v", err)
	}
	if _, err := a.Check("alex", "correct horse battery", "10.0.0.4"); err != nil {
		t.Errorf("other clients must not be locked out: %v", err)
	}
	tok := a.NewSession("alex", "10.0.0.2")
	if s, ok := a.Session(tok); !ok || s.Name != "alex" {
		t.Fatal("new session invalid")
	}
	if err := a.ChangePassword("alex", "another good password"); err != nil {
		t.Fatal(err)
	}
	if a.Valid(tok) {
		t.Error("password change must end the user's sessions")
	}
}

func TestInitialPasswordOnlyOnce(t *testing.T) {
	a := NewAuth(t.TempDir())
	if err := a.SetupFirst("admin", "first password"); err != nil {
		t.Fatal(err)
	}
	if err := a.SetupFirst("other", "second password"); err != ErrAlreadySetUp {
		t.Fatalf("second setup: %v", err)
	}
	if _, err := a.Check("admin", "first password", "10.0.0.2"); err != nil {
		t.Fatal("first password should still work")
	}
}

func TestIPv6ClientsShareLockout(t *testing.T) {
	a := NewAuth(t.TempDir())
	_ = a.SetupFirst("admin", "correct horse battery")
	for i := 0; i < 5; i++ {
		_, _ = a.Check("admin", "wrong", fmt.Sprintf("fd00::%x", i+1)) // same /64, new address each time
	}
	if _, err := a.Check("admin", "correct horse battery", "fd00::99"); err != ErrLocked {
		t.Errorf("rotating IPv6 addresses should not dodge the lockout, got %v", err)
	}
}

// The single-password file of earlier builds becomes the "admin" account.
func TestLegacyPasswordMigrates(t *testing.T) {
	dir := t.TempDir()
	old := NewAuth(dir)
	if err := old.writeLegacy("legacy password"); err != nil {
		t.Fatal(err)
	}
	a := NewAuth(dir)
	if a.SetupRequired() {
		t.Fatal("legacy password ignored")
	}
	if acct, err := a.Check("admin", "legacy password", "10.0.0.2"); err != nil || acct.Role != RoleAdmin {
		t.Fatalf("legacy sign-in: %+v %v", acct, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "admin.json")); !os.IsNotExist(err) {
		t.Error("legacy file kept")
	}
}

func TestUserManagement(t *testing.T) {
	a := NewAuth(t.TempDir())
	_ = a.SetupFirst("alex", "correct horse battery")
	if err := a.CreateUser("sam", RoleViewer, "viewer password"); err != nil {
		t.Fatal(err)
	}
	if err := a.CreateUser("Sam", RoleAdmin, "viewer password"); err != ErrUserExists {
		t.Errorf("duplicate: %v", err)
	}
	if err := a.CreateUser("kim", "root", "some password"); err != ErrBadRole {
		t.Errorf("bad role: %v", err)
	}
	tok := a.NewSession("sam", "10.0.0.5")
	viewer := RoleViewer
	admin := RoleAdmin
	if err := a.UpdateUser("sam", &admin, nil, false); err != nil {
		t.Fatal(err)
	}
	if a.Valid(tok) {
		t.Error("role change must end the user's sessions")
	}
	if err := a.UpdateUser("alex", &viewer, nil, false); err != nil {
		t.Fatal(err) // sam is an admin now, so alex may step down
	}
	if err := a.UpdateUser("sam", &viewer, nil, false); err != ErrLastAdmin {
		t.Errorf("last admin demoted: %v", err)
	}
	if err := a.DeleteUser("sam"); err != ErrLastAdmin {
		t.Errorf("last admin deleted: %v", err)
	}
	if err := a.DeleteUser("nobody"); err != ErrNoUser {
		t.Errorf("delete unknown: %v", err)
	}
	if got := a.Users(); len(got) != 2 || got[0].Name != "alex" || got[0].Role != RoleViewer {
		t.Errorf("users = %+v", got)
	}
}

// RFC 6238 appendix B, SHA-1, 8 digits.
func TestTOTPVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for ts, want := range map[int64]string{59: "94287082", 1111111109: "07081804", 1234567890: "89005924", 2000000000: "69279037"} {
		if got := totpCode(secret, ts/30, 8); got != want {
			t.Errorf("t=%d: %s, want %s", ts, got, want)
		}
	}
}

func TestTwoStepSignIn(t *testing.T) {
	a := NewAuth(t.TempDir())
	_ = a.SetupFirst("alex", "correct horse battery")
	secret, uri, err := a.StartTOTP("alex", "192.168.1.1")
	if err != nil || !strings.HasPrefix(uri, "otpauth://totp/GateNova:alex@192.168.1.1?") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("start: %q %v", uri, err)
	}
	raw, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	now := time.Now()
	code := func(at time.Time) string { return totpCode(raw, at.Unix()/30, 6) }
	if _, err := a.EnableTOTP("alex", "000000"); err != ErrBadCode && code(now) != "000000" {
		t.Errorf("wrong code enabled two-step: %v", err)
	}
	recovery, err := a.EnableTOTP("alex", code(now))
	if err != nil || len(recovery) != 10 {
		t.Fatalf("enable: %v %v", recovery, err)
	}
	acct, err := a.Check("alex", "correct horse battery", "10.0.0.2")
	if err != nil || !acct.TOTP {
		t.Fatalf("check: %+v %v", acct, err)
	}
	// The code used to turn two-step on is spent; the next one works once,
	// and only from the address that entered the password.
	next := code(now.Add(30 * time.Second))
	ticket := a.NewTicket("alex", "10.0.0.2")
	if _, err := a.VerifyTicket(ticket, next, "10.0.0.7"); err != ErrBadCode {
		t.Errorf("ticket used from another address: %v", err)
	}
	ticket = a.NewTicket("alex", "10.0.0.2")
	if _, err := a.VerifyTicket(ticket, code(now), "10.0.0.2"); err != ErrBadCode {
		t.Errorf("the enabling code worked again: %v", err)
	}
	ticket = a.NewTicket("alex", "10.0.0.2")
	if _, err := a.VerifyTicket(ticket, next, "10.0.0.2"); err != nil {
		t.Fatalf("next code: %v", err)
	}
	ticket = a.NewTicket("alex", "10.0.0.2")
	if _, err := a.VerifyTicket(ticket, next, "10.0.0.2"); err != ErrBadCode {
		t.Errorf("a code must not work twice: %v", err)
	}
	ticket = a.NewTicket("alex", "10.0.0.2")
	if s, err := a.VerifyTicket(ticket, recovery[0], "10.0.0.2"); err != nil || s.Name != "alex" {
		t.Fatalf("recovery code: %v", err)
	}
	ticket = a.NewTicket("alex", "10.0.0.2")
	if _, err := a.VerifyTicket(ticket, recovery[0], "10.0.0.2"); err != ErrBadCode {
		t.Errorf("recovery codes are single use: %v", err)
	}
	if err := a.UpdateUser("alex", nil, nil, true); err != nil {
		t.Fatal(err)
	}
	if acct, _ := a.Check("alex", "correct horse battery", "10.0.0.2"); acct.TOTP {
		t.Error("two-step not reset")
	}
}

func TestAllowedPaths(t *testing.T) {
	for _, c := range []struct {
		m, p string
		ok   bool
	}{
		{"GET", "/api/v1/status", true},
		{"PUT", "/api/v1/candidate", true},
		{"POST", "/api/v1/hook/ppp-up", false},
		{"POST", "/api/v1/events", false},
		{"GET", "/api/v1/events", true},
		{"GET", "/api/v1/../v1/hook/dhcp", false},
		{"GET", "/api/v1/secret", false},
	} {
		if got := allowed(c.m, c.p); got != c.ok {
			t.Errorf("allowed(%s %s) = %v", c.m, c.p, got)
		}
	}
}

func TestHostAllowed(t *testing.T) {
	s := &Server{names: map[string]bool{"localhost": true, "edge": true, "edge.lan": true}}
	for host, want := range map[string]bool{
		"192.168.1.1":        true,
		"192.168.1.1:443":    true,
		"[fd00::1]:443":      true,
		"edge.lan":           true,
		"EDGE.lan.":          true,
		"edge.attacker.com":  false,
		"router.example.com": false,
		"":                   false,
		"192.168.1.1.nip.io": false,
	} {
		if got := s.hostAllowed(host); got != want {
			t.Errorf("hostAllowed(%q) = %v, want %v", host, got, want)
		}
	}
}
