package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"gatenova/internal/config"
)

const (
	StateDir      = "/var/lib/gatenova"
	RunningPath   = StateDir + "/config.json"
	CandidatePath = StateDir + "/candidate.json"
	HistoryDir    = StateDir + "/history"
	HistoryIndex  = HistoryDir + "/index.json"
	maxHistory    = 50
)

// HistoryEntry describes one applied configuration.
type HistoryEntry struct {
	ID      int             `json:"id"`
	Time    time.Time       `json:"time"`
	Summary []config.Change `json:"summary"`
	Note    string          `json:"note,omitempty"`
	User    string          `json:"user,omitempty"` // who applied it
}

type store struct {
	sys System
	// unknown lists settings in the saved file that this version does not
	// know (written by a newer version); they are dropped at the next save.
	unknown []string
}

func (s *store) loadConfig(path string) (*config.Config, error) {
	b, err := s.sys.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := config.Parse(b)
	if err == nil && path == RunningPath {
		if u := config.Unknown(b); len(u) > 0 {
			s.unknown = u
		}
	}
	return c, err
}

func (s *store) saveConfig(path string, c *config.Config) error {
	return s.sys.WriteFile(path, c.Marshal(), 0o600)
}

func (s *store) history() []HistoryEntry {
	var idx []HistoryEntry
	if b, err := s.sys.ReadFile(HistoryIndex); err == nil {
		_ = json.Unmarshal(b, &idx)
	}
	sort.Slice(idx, func(i, j int) bool { return idx[i].ID > idx[j].ID })
	return idx
}

func (s *store) snapshotPath(id int) string { return fmt.Sprintf("%s/%06d.json", HistoryDir, id) }

func (s *store) addHistory(c *config.Config, summary []config.Change, note, user string) (HistoryEntry, error) {
	idx := s.history()
	next := 1
	if len(idx) > 0 {
		next = idx[0].ID + 1
	}
	e := HistoryEntry{ID: next, Time: time.Now().UTC(), Summary: summary, Note: note, User: user}
	if err := s.saveConfig(s.snapshotPath(next), c); err != nil {
		return e, err
	}
	idx = append([]HistoryEntry{e}, idx...)
	for len(idx) > maxHistory {
		old := idx[len(idx)-1]
		_ = s.sys.Remove(s.snapshotPath(old.ID))
		idx = idx[:len(idx)-1]
	}
	b, _ := json.MarshalIndent(idx, "", "  ")
	return e, s.sys.WriteFile(HistoryIndex, b, 0o600)
}

func (s *store) snapshot(id int) (*config.Config, error) {
	return s.loadConfig(s.snapshotPath(id))
}

func isNotExist(err error) bool {
	return err != nil && os.IsNotExist(err)
}
