package agent

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// System is the agent's only door to the machine: files and commands.
// The dry-run implementation records instead of acting, so the whole
// agent can run on a laptop for UI development and tests.
type System interface {
	WriteFile(path string, data []byte, mode os.FileMode) error
	ReadFile(path string) ([]byte, error)
	ReadDir(path string) ([]os.DirEntry, error)
	Remove(path string) error
	Run(name string, args ...string) (string, error)
	RunStdin(stdin string, name string, args ...string) (string, error)
	DryRun() bool
}

// Real acts on the live system.
type Real struct{}

func (Real) DryRun() bool { return false }

func (Real) WriteFile(path string, data []byte, mode os.FileMode) error {
	return atomicWrite(path, data, mode)
}

func (Real) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

func (Real) ReadDir(path string) ([]os.DirEntry, error) { return os.ReadDir(path) }

func (Real) Remove(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (r Real) Run(name string, args ...string) (string, error) { return r.RunStdin("", name, args...) }

// longRunning lists programs that may legitimately take longer than the
// default 30 s limit.
var longRunning = map[string]time.Duration{
	"/usr/lib/systemd/systemd-sysupdate": 30 * time.Minute,
	"tracepath":                          90 * time.Second,
}

func (Real) RunStdin(stdin, name string, args ...string) (string, error) {
	limit := 30 * time.Second
	if d, ok := longRunning[name]; ok {
		limit = d
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

// Dry writes files under Root and only logs commands.
type Dry struct {
	Root string
	mu   sync.Mutex
	Log  []string
}

func (d *Dry) DryRun() bool { return true }

func (d *Dry) path(p string) string { return filepath.Join(d.Root, p) }

func (d *Dry) WriteFile(path string, data []byte, mode os.FileMode) error {
	return atomicWrite(d.path(path), data, mode)
}

func (d *Dry) ReadFile(path string) ([]byte, error) { return os.ReadFile(d.path(path)) }

func (d *Dry) ReadDir(path string) ([]os.DirEntry, error) { return os.ReadDir(d.path(path)) }

func (d *Dry) Remove(path string) error {
	err := os.Remove(d.path(path))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (d *Dry) Run(name string, args ...string) (string, error) { return d.RunStdin("", name, args...) }

func (d *Dry) RunStdin(stdin, name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	d.mu.Lock()
	d.Log = append(d.Log, line)
	if len(d.Log) > 500 {
		d.Log = d.Log[len(d.Log)-500:]
	}
	d.mu.Unlock()
	slog.Debug("dry-run", "cmd", line)
	// The dry agent has no running services to stop.
	if strings.HasPrefix(line, "systemctl show --property=ActiveState --value gatenova-") {
		return "inactive\n", nil
	}
	return "", nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".gn-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// The new name is in the directory, which has to reach the disk too, or
	// a power cut in the next seconds brings the old file back. The file is
	// in place by now, so this is no reason to report a failed write.
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		if err := dir.Sync(); err != nil {
			slog.Debug("directory sync", "path", path, "err", err)
		}
		dir.Close()
	}
	return nil
}
