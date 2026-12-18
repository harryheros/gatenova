package api

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// An update file goes through the web side to the agent as it is, in a
// stream (a release's file is about 200 MB), and only for administrators.
func TestUpdateUploadReachesTheAgent(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "agent.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var got [32]byte
	var n int64
	agent := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, _ = io.Copy(h, r.Body)
		copy(got[:], h.Sum(nil))
		fmt.Fprintf(w, `{"version":"9.9.9"}`)
	}))
	agent.Listener = l
	agent.Start()
	defer agent.Close()

	s := New(Options{AgentSock: sock, DataDir: dir, Dev: true})
	_ = s.auth.SetupFirst("alex", "correct horse battery")
	_ = s.auth.CreateUser("sam", RoleViewer, "viewer password")
	file := bytes.Repeat([]byte("gatenova update "), 1<<20/16*24) // 24 MB
	do := func(user string) int {
		req := httptest.NewRequest("POST", "http://192.168.1.1/api/v1/system/update/upload", bytes.NewReader(file))
		req.Header.Set("X-GateNova", "1")
		req.Header.Set("Content-Type", "application/octet-stream")
		req.AddCookie(&http.Cookie{Name: cookieName, Value: s.auth.NewSession(user, "192.168.1.50")})
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	if code := do("sam"); code != 403 || n != 0 {
		t.Errorf("a read-only account uploaded an update: %d, %d bytes", code, n)
	}
	if code := do("alex"); code != 200 {
		t.Fatalf("upload: %d", code)
	}
	if n != int64(len(file)) || got != sha256.Sum256(file) {
		t.Errorf("the agent got %d bytes (want %d), changed: %v", n, len(file), got != sha256.Sum256(file))
	}
}
