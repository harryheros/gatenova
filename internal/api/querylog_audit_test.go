package api

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestQueryLogAdminOnlyAndMandatoryAuditBeforeStart(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "agent.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var agentHits atomic.Int32
	agentSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/dns/querylog" && r.Method == http.MethodPost {
			agentHits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state":{"on":true,"full_ip":false,"count":0},"entries":[]}`))
	}))
	agentSrv.Listener = l
	agentSrv.Start()
	defer agentSrv.Close()

	s := New(Options{AgentSock: sock, DataDir: dir, Dev: true})
	if err := s.auth.SetupFirst("admin", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if err := s.auth.CreateUser("viewer", RoleViewer, "viewer password 123"); err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	do := func(user, method, path, body string) (int, string) {
		req := httptest.NewRequest(method, "http://192.168.1.1"+path, strings.NewReader(body))
		req.Header.Set("X-GateNova", "1")
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: cookieName, Value: s.auth.NewSession(user, "192.168.1.50")})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// 1. Viewer is forbidden from GET, POST, DELETE on /api/v1/dns/querylog.
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		if code, body := do("viewer", method, "/api/v1/dns/querylog", `{"minutes":15}`); code != http.StatusForbidden {
			t.Errorf("viewer %s /api/v1/dns/querylog = %d (%s), want 403", method, code, body)
		}
	}
	// Viewer IS allowed read-only rule checker POST /api/v1/dns/filter/why.
	if code, body := do("viewer", http.MethodPost, "/api/v1/dns/filter/why", `{"name":"ads.example.com"}`); code != http.StatusOK {
		t.Errorf("viewer POST /api/v1/dns/filter/why = %d (%s), want 200", code, body)
	}

	// 2. Admin starting query log writes an audit entry BEFORE hitting agent.
	if code, body := do("admin", http.MethodPost, "/api/v1/dns/querylog", `{"minutes":15,"full_ip":false}`); code != http.StatusOK || agentHits.Load() != 1 {
		t.Fatalf("admin start querylog = %d (%s), agentHits=%d", code, body, agentHits.Load())
	}
	foundAudit := false
	for _, e := range s.audit.list(20, "") {
		if e.Action == "dns_querylog_start" && e.User == "admin" && strings.Contains(e.Detail, "minutes=15") {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatal("starting DNS query log did not write an Audit Log entry")
	}

	// 3. If Audit Log cannot be written to disk, starting query log MUST be
	// refused (HTTP 500) and MUST NOT call the agent.
	badDir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(badDir, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.audit.path = filepath.Join(badDir, "audit.jsonl")
	if code, body := do("admin", http.MethodPost, "/api/v1/dns/querylog", `{"minutes":60,"full_ip":true}`); code != http.StatusInternalServerError {
		t.Fatalf("unwritable audit log allowed querylog start: HTTP %d (%s)", code, body)
	}
	if agentHits.Load() != 1 {
		t.Fatalf("agent was called even though audit log write failed (hits=%d)", agentHits.Load())
	}
}
