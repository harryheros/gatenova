package api

import (
	"bufio"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// maxAuditEntries is how many entries are kept on disk and listed; older
// ones make way for new ones. Every entry also goes to the journal, so
// remote syslog keeps a copy of all of them off the box.
const maxAuditEntries = 2000

// AuditEntry is one persistent administrative or authentication record.
type AuditEntry struct {
	Time    time.Time `json:"time"`
	User    string    `json:"user"`
	Role    string    `json:"role,omitempty"`
	IP      string    `json:"ip"`
	Via     string    `json:"via"`     // web | ssh | token
	Action  string    `json:"action"`  // login, config_apply, user_create, ...
	Outcome string    `json:"outcome"` // ok | denied | error
	Detail  string    `json:"detail,omitempty"`
}

type auditLog struct {
	path    string
	mu      sync.Mutex
	entries []AuditEntry
	failed  error // the last write to disk, until one works again
}

func newAuditLog(dir string) *auditLog {
	al := &auditLog{}
	if dir != "" {
		al.path = filepath.Join(dir, "audit.jsonl")
		al.load()
	}
	return al
}

func (al *auditLog) load() {
	f, err := os.Open(al.path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16<<10), 128<<10)
	for sc.Scan() {
		var e AuditEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil && !e.Time.IsZero() {
			al.entries = append(al.entries, e)
		}
	}
	if len(al.entries) > maxAuditEntries {
		al.entries = al.entries[len(al.entries)-maxAuditEntries:]
	}
}

func (al *auditLog) record(e AuditEntry) {
	_ = al.recordErr(e, false)
}

// recordRequired persists e synchronously to disk (with fsync) and returns any
// error, including when persistent audit storage is unconfigured.
func (al *auditLog) recordRequired(e AuditEntry) error {
	return al.recordErr(e, true)
}

func (al *auditLog) recordErr(e AuditEntry, requireDisk bool) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.Outcome == "" {
		e.Outcome = "ok"
	}
	if e.Via == "" {
		e.Via = "web"
	}
	slog.Info("audit", "user", e.User, "role", e.Role, "ip", e.IP, "via", e.Via, "action", e.Action, "outcome", e.Outcome, "detail", e.Detail)
	al.mu.Lock()
	defer al.mu.Unlock()
	if al.path == "" {
		al.entries = append(al.entries, e)
		if requireDisk {
			err := errors.New("audit log storage is not configured")
			al.failed = err
			return err
		}
		return nil
	}
	al.entries = append(al.entries, e)
	var err error
	if len(al.entries) > maxAuditEntries {
		al.entries = al.entries[len(al.entries)-maxAuditEntries:]
		err = al.rewriteLocked()
	} else {
		err = al.appendLocked(e)
	}
	if err != nil {
		slog.Error("audit log not saved", "err", err)
	}
	al.failed = err
	return err
}

func (al *auditLog) appendLocked(e AuditEntry) error {
	if err := os.MkdirAll(filepath.Dir(al.path), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(al.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (al *auditLog) rewriteLocked() error {
	var buf strings.Builder
	for _, e := range al.entries {
		if b, err := json.Marshal(e); err == nil {
			buf.Write(b)
			buf.WriteByte('\n')
		}
	}
	return writeFileSync(al.path, []byte(buf.String()), 0o600)
}

// unsaved says why the last entry could not be written to disk, or "".
func (al *auditLog) unsaved() string {
	al.mu.Lock()
	defer al.mu.Unlock()
	if al.failed == nil {
		return ""
	}
	return al.failed.Error()
}

// list returns entries newest first, optionally filtered by substring query.
func (al *auditLog) list(limit int, query string) []AuditEntry {
	if limit <= 0 || limit > maxAuditEntries {
		limit = 200
	}
	q := strings.ToLower(strings.TrimSpace(query))
	al.mu.Lock()
	defer al.mu.Unlock()
	out := make([]AuditEntry, 0, min(limit, len(al.entries)))
	for i := len(al.entries) - 1; i >= 0 && len(out) < limit; i-- {
		e := al.entries[i]
		if q != "" {
			hay := strings.ToLower(e.User + " " + e.IP + " " + e.Via + " " + e.Action + " " + e.Outcome + " " + e.Detail)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}
