package agent

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"slices"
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

// history lists the applied configurations, newest first. The snapshots are
// what counts and the index describes them: when it cannot be read, or lacks
// the newest snapshot because the router stopped between writing the two,
// the entries come from the snapshots.
func (s *store) history() []HistoryEntry {
	idx, _, _ := s.readHistory()
	return idx
}

// readHistory also returns the highest snapshot number in use. It fails when
// what is there cannot be told; nothing may be written then.
func (s *store) readHistory() (idx []HistoryEntry, last int, err error) {
	b, err := s.sys.ReadFile(HistoryIndex)
	if err == nil {
		if err := json.Unmarshal(b, &idx); err != nil {
			slog.Warn("the history index is damaged; listing the snapshots", "err", err)
			idx = nil
		}
	} else if !isNotExist(err) {
		slog.Warn("the history index cannot be read; listing the snapshots", "err", err)
	}
	sort.Slice(idx, func(i, j int) bool { return idx[i].ID > idx[j].ID })

	files, err := s.sys.ReadDir(HistoryDir)
	if err != nil && !isNotExist(err) {
		return idx, 0, err
	}
	saved := map[int]time.Time{}
	for _, f := range files {
		var id int
		if _, err := fmt.Sscanf(f.Name(), "%d.json", &id); err != nil || s.snapshotPath(id) != HistoryDir+"/"+f.Name() {
			continue
		}
		if fi, err := f.Info(); err == nil {
			saved[id] = fi.ModTime().UTC()
			last = max(last, id)
		}
	}
	// An entry without its snapshot can be neither shown nor restored.
	idx = slices.DeleteFunc(idx, func(e HistoryEntry) bool { _, ok := saved[e.ID]; return !ok })
	return append(s.unlisted(idx, saved), idx...), last, nil
}

// unlisted describes the snapshots that are newer than the index knows, by
// number and by time, newest first. By number alone, old snapshots would
// come first where 1.3.8 or earlier started a damaged history over. The
// time is that of the file, which runs some milliseconds behind the clock.
func (s *store) unlisted(idx []HistoryEntry, saved map[int]time.Time) []HistoryEntry {
	var ids []int
	for id, at := range saved {
		if len(idx) == 0 || id > idx[0].ID && at.After(idx[0].Time.Add(-time.Second)) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	sort.Ints(ids)
	var prev *config.Config
	if len(idx) > 0 {
		prev, _ = s.snapshot(idx[0].ID)
	}
	var out []HistoryEntry
	for _, id := range ids {
		c, err := s.snapshot(id)
		if err != nil {
			continue
		}
		e := HistoryEntry{ID: id, Time: saved[id], Note: "recovered"}
		if prev != nil {
			e.Summary = config.Diff(prev, c)
		}
		if len(e.Summary) == 0 {
			e.Summary = []config.Change{{Section: "system", Text: "Listed again from its snapshot"}}
		}
		out = append(out, e)
		prev = c
	}
	slices.Reverse(out)
	return out
}

func (s *store) snapshotPath(id int) string { return fmt.Sprintf("%s/%06d.json", HistoryDir, id) }

// addHistory saves a snapshot, then the index that lists it, and only then
// removes the snapshots that dropped out: whatever fails, or wherever the
// router stops, every listed entry still has its snapshot.
func (s *store) addHistory(c *config.Config, summary []config.Change, note, user string) (HistoryEntry, error) {
	idx, last, err := s.readHistory()
	if err != nil {
		return HistoryEntry{}, err
	}
	e := HistoryEntry{ID: last + 1, Time: time.Now().UTC(), Summary: summary, Note: note, User: user}
	if err := s.saveConfig(s.snapshotPath(e.ID), c); err != nil {
		return e, err
	}
	idx = append([]HistoryEntry{e}, idx...)
	keep := idx[:min(len(idx), maxHistory)]
	b, _ := json.MarshalIndent(keep, "", "  ")
	if err := s.sys.WriteFile(HistoryIndex, b, 0o600); err != nil {
		_ = s.sys.Remove(s.snapshotPath(e.ID))
		return e, err
	}
	for _, old := range idx[len(keep):] {
		_ = s.sys.Remove(s.snapshotPath(old.ID))
	}
	return e, nil
}

func (s *store) snapshot(id int) (*config.Config, error) {
	return s.loadConfig(s.snapshotPath(id))
}

func isNotExist(err error) bool {
	return err != nil && os.IsNotExist(err)
}
