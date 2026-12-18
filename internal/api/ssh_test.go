package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newKey(t *testing.T) (ssh.PublicKey, string) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := ssh.NewPublicKey(pub)
	return pk, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " alex@laptop"
}

// SSH signs in with the router's accounts: an administrator's password or
// one of the public keys added to the account; read-only accounts never.
func TestSSHSignIn(t *testing.T) {
	dir := t.TempDir()
	s := New(Options{AgentSock: filepath.Join(dir, "none.sock"), DataDir: dir, Dev: true})
	_ = s.auth.SetupFirst("alex", "correct horse battery")
	_ = s.auth.CreateUser("sam", RoleViewer, "viewer password")
	h, sock := s.Handler(), s.SSHAuthHandler()
	web := func(user, method, path, body string) (int, string) {
		req := httptest.NewRequest(method, "http://192.168.1.1"+path, strings.NewReader(body))
		req.Header.Set("X-GateNova", "1")
		req.AddCookie(&http.Cookie{Name: cookieName, Value: s.auth.NewSession(user, "192.168.1.50")})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	ask := func(path string, q map[string]string) (int, string) {
		b, _ := json.Marshal(q)
		rec := httptest.NewRecorder()
		sock.ServeHTTP(rec, httptest.NewRequest("POST", "http://api"+path, strings.NewReader(string(b))))
		return rec.Code, rec.Body.String()
	}
	pk, line := newKey(t)
	other, _ := newKey(t)
	body, _ := json.Marshal(map[string]string{"key": line})
	if code, out := web("alex", "POST", "/api/auth/ssh-keys", string(body)); code != 200 || !strings.Contains(out, ssh.FingerprintSHA256(pk)) || !strings.Contains(out, "alex@laptop") {
		t.Fatalf("add key: %d %s", code, out)
	}
	if code, _ := web("alex", "POST", "/api/auth/ssh-keys", string(body)); code != 400 {
		t.Errorf("the same key added twice: %d", code)
	}
	for _, bad := range []string{`{"key":"not a key"}`, `{"key":"command=\"x\" ` + line + `"}`} {
		if code, _ := web("alex", "POST", "/api/auth/ssh-keys", bad); code != 400 {
			t.Errorf("%s accepted: %d", bad, code)
		}
	}
	if code, _ := web("sam", "POST", "/api/auth/ssh-keys", string(body)); code != 403 {
		t.Errorf("a read-only account added a key: %d", code)
	}
	key := func(user string, k ssh.PublicKey) int {
		code, _ := ask("/ssh/key", map[string]string{"user": user, "key": string(ssh.MarshalAuthorizedKey(k)), "ip": "192.168.1.50"})
		return code
	}
	if c := key("alex", pk); c != 200 {
		t.Errorf("alex's key: %d", c)
	}
	if c := key("ALEX", pk); c != 200 {
		t.Errorf("usernames are not case-sensitive: %d", c)
	}
	if c := key("alex", other); c != 401 {
		t.Errorf("a key not on the account: %d", c)
	}
	if c := key("sam", pk); c != 401 {
		t.Errorf("another account's key: %d", c)
	}
	pw := func(user, p string) int {
		code, _ := ask("/ssh/password", map[string]string{"user": user, "password": p, "ip": "192.168.1.51"})
		return code
	}
	if c := pw("alex", "correct horse battery"); c != 200 {
		t.Errorf("alex's password: %d", c)
	}
	if c := pw("alex", "wrong"); c != 401 {
		t.Errorf("wrong password: %d", c)
	}
	if c := pw("sam", "viewer password"); c != 403 {
		t.Errorf("read-only account: %d", c)
	}
	if code, _ := ask("/ssh/password", map[string]string{"user": "alex", "password": "correct horse battery", "ip": "nowhere"}); code != 400 {
		t.Errorf("no client address: %d", code)
	}
	if code, out := web("alex", "DELETE", "/api/auth/ssh-keys?fingerprint="+url.QueryEscape(ssh.FingerprintSHA256(pk)), ""); code != 200 || strings.Contains(out, "SHA256") {
		t.Fatalf("remove key: %d %s", code, out)
	}
	if c := key("alex", pk); c != 401 {
		t.Errorf("a removed key still signs in: %d", c)
	}
}
