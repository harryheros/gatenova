package api

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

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
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.Outcome == "" {
		e.Outcome = "ok"
	}
	if e.Via == "" {
		e.Via = "web"
	}
	al.mu.Lock()
	defer al.mu.Unlock()
	al.entries = append(al.entries, e)
	if len(al.entries) > maxAuditEntries {
		al.entries = al.entries[len(al.entries)-maxAuditEntries:]
		al.rewriteLocked()
		return
	}
	if al.path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(al.path), 0o700)
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	f, err := os.OpenFile(al.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
}

func (al *auditLog) rewriteLocked() {
	if al.path == "" {
		return
	}
	var buf strings.Builder
	for _, e := range al.entries {
		if b, err := json.Marshal(e); err == nil {
			buf.Write(b)
			buf.WriteByte('\n')
		}
	}
	_ = writeFileSync(al.path, []byte(buf.String()), 0o600)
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
