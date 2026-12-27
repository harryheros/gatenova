package console

import (
	"os"
	"path/filepath"
	"testing"
)

// After a factory reset nothing of the previous owner is left: no API
// token, private key or paused device. Only the audit log stays.
func TestFactoryResetErasesEverythingButTheAuditLog(t *testing.T) {
	state, api := t.TempDir(), t.TempDir()
	for _, f := range []string{
		state + "/config.json", state + "/candidate.json", state + "/history/000001.json", state + "/history/index.json",
		state + "/paused.json", state + "/known-devices.json", state + "/usage.json", state + "/wan-quality.json",
		state + "/ssh/host_key", state + "/a-file-added-later",
		api + "/users.json", api + "/tokens.json", api + "/acme.json", api + "/custom.key", api + "/custom.crt",
		api + "/tls.key", api + "/tls.crt", api + "/audit.jsonl",
	} {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := eraseState(state, api, filepath.Join(state, "missing")); err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, dir := range []string{state, api} {
		entries, err := os.ReadDir(dir) // the directories are mount points and stay
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			left = append(left, e.Name())
		}
	}
	if len(left) != 1 || left[0] != "audit.jsonl" {
		t.Errorf("left after a factory reset: %v", left)
	}
}
