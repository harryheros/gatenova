package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The sign-in state says where this session is from, as admin@192.168.1.50.
func TestSignInStateHasClientAddress(t *testing.T) {
	dir := t.TempDir()
	s := New(Options{AgentSock: filepath.Join(dir, "none.sock"), DataDir: dir, Dev: true})
	_ = s.auth.SetupFirst("admin", "correct horse battery")
	req := httptest.NewRequest("GET", "http://192.168.1.1/api/auth", nil)
	req.RemoteAddr = "192.168.1.50:51000"
	req.AddCookie(&http.Cookie{Name: cookieName, Value: s.auth.NewSession("admin", "192.168.1.50")})
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	var out struct{ User *Account }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.User == nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if out.User.Name != "admin" || out.User.IP != "192.168.1.50" || time.Since(out.User.Since) > time.Minute {
		t.Errorf("user %+v", out.User)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "http://192.168.1.1/api/auth/users", nil)
	req.Header.Set("X-GateNova", "1")
	req.AddCookie(&http.Cookie{Name: cookieName, Value: s.auth.NewSession("admin", "192.0.2.1")})
	s.Handler().ServeHTTP(rec, req)
	var list []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list) != 1 || list[0]["ip"] != nil {
		t.Errorf("the account list carries addresses: %s", rec.Body)
	}
}

// Last sign-in is recorded for the web interface when a session starts,
// and for SSH only when novad ssh reports a completed sign-in.
func TestLastSignIn(t *testing.T) {
	dir := t.TempDir()
	s := New(Options{AgentSock: filepath.Join(dir, "none.sock"), DataDir: dir, Dev: true})
	_ = s.auth.SetupFirst("admin", "correct horse battery")
	_ = s.auth.CreateUser("sam", RoleAdmin, "another password")
	last := func(name string) time.Time { a, _ := s.auth.Account(name); return a.LastLogin }
	if !last("sam").IsZero() {
		t.Fatal("a new account has signed in")
	}
	req := httptest.NewRequest("POST", "http://192.168.1.1/api/auth/login", strings.NewReader(`{"username":"sam","password":"another password"}`))
	req.Header.Set("X-GateNova", "1")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || time.Since(last("sam")) > time.Minute {
		t.Fatalf("web sign-in not recorded: %d %s", rec.Code, rec.Body)
	}
	sock := s.SSHAuthHandler()
	ask := func(path, body string) int {
		rec := httptest.NewRecorder()
		sock.ServeHTTP(rec, httptest.NewRequest("POST", "http://api"+path, strings.NewReader(body)))
		return rec.Code
	}
	if c := ask("/ssh/password", `{"user":"admin","password":"correct horse battery","ip":"192.168.1.9"}`); c != 200 {
		t.Fatal(c)
	}
	if !last("admin").IsZero() {
		t.Error("an SSH password check alone counted as a sign-in")
	}
	if c := ask("/ssh/signed-in", `{"user":"admin","ip":"192.168.1.9"}`); c != 200 || time.Since(last("admin")) > time.Minute {
		t.Errorf("SSH sign-in not recorded: %d", c)
	}
	if c := ask("/ssh/signed-in", `{"user":"nobody","ip":"192.168.1.9"}`); c != 404 {
		t.Errorf("unknown account: %d", c)
	}
}
