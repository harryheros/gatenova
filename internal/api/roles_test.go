package api

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// A read-only account sees settings without secrets, can run diagnostics
// and cannot change anything; the agent learns who asked.
func TestViewerIsReadOnly(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "agent.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	agent := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"user":"`+r.Header.Get("X-GateNova-User")+`","wans":[{"pppoe":{"password":"isp-secret"}}],"wireguard":{"private_key":"k","public_key":"pub"}}`)
	}))
	agent.Listener = l
	agent.Start()
	defer agent.Close()

	s := New(Options{AgentSock: sock, DataDir: dir, Dev: true})
	_ = s.auth.SetupFirst("alex", "correct horse battery")
	_ = s.auth.CreateUser("sam", RoleViewer, "viewer password")
	h := s.Handler()
	do := func(user, method, path string) (int, string) {
		req := httptest.NewRequest(method, "http://192.168.1.1"+path, strings.NewReader("{}"))
		req.Header.Set("X-GateNova", "1")
		req.AddCookie(&http.Cookie{Name: cookieName, Value: s.auth.NewSession(user, "192.168.1.50")})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	code, body := do("sam", "GET", "/api/v1/state")
	if code != 200 || strings.Contains(body, "isp-secret") || strings.Contains(body, `"private_key":"k"`) || !strings.Contains(body, `"public_key":"pub"`) || !strings.Contains(body, `"user":"sam"`) {
		t.Errorf("viewer state: %d %s", code, body)
	}
	if code, _ := do("sam", "POST", "/api/v1/apply"); code != 403 {
		t.Errorf("viewer apply: %d", code)
	}
	if code, _ := do("sam", "POST", "/api/v1/diag/ping"); code != 200 {
		t.Errorf("viewer ping: %d", code)
	}
	if code, _ := do("sam", "GET", "/api/auth/users"); code != 403 {
		t.Errorf("viewer lists users: %d", code)
	}
	code, body = do("alex", "GET", "/api/v1/state")
	if code != 200 || !strings.Contains(body, "isp-secret") || !strings.Contains(body, `"user":"alex"`) {
		t.Errorf("admin state: %d %s", code, body)
	}
	if code, _ := do("alex", "DELETE", "/api/auth/users/alex"); code != 400 {
		t.Errorf("deleting yourself: %d", code)
	}
}
