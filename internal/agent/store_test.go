package agent

import (
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"gatenova/internal/config"
)

// named is the running configuration under another host name, to tell
// snapshots apart.
func named(a *Agent, name string) *config.Config {
	c := a.running.Clone()
	c.System.Hostname = name
	return c
}

func add(t *testing.T, a *Agent, name string) HistoryEntry {
	t.Helper()
	e, err := a.store.addHistory(named(a, name), []config.Change{{Section: "system", Text: name}}, "", "admin")
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// checkHistory wants these host names, newest first, each readable.
func checkHistory(t *testing.T, a *Agent, want ...string) {
	t.Helper()
	var got []string
	for _, e := range a.History() {
		c, err := a.Snapshot(e.ID)
		if err != nil {
			t.Errorf("entry %d is listed and cannot be read: %v", e.ID, err)
			continue
		}
		if len(e.Summary) == 0 || e.Time.IsZero() {
			t.Errorf("entry %d says nothing: %+v", e.ID, e)
		}
		got = append(got, c.System.Hostname)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("history = %v, want %v", got, want)
	}
}

// Without a readable index the history comes from the snapshots, and the
// next change writes a good index again. No snapshot is overwritten.
func TestHistoryIndexRebuilt(t *testing.T) {
	for name, damage := range map[string]func(*faulty) error{
		"damaged": func(f *faulty) error { return f.WriteFile(HistoryIndex, []byte(`[{"id":3,`), 0o600) },
		"empty":   func(f *faulty) error { return f.WriteFile(HistoryIndex, nil, 0o600) },
		"missing": func(f *faulty) error { return f.Remove(HistoryIndex) },
	} {
		t.Run(name, func(t *testing.T) {
			a, f := newFaulty(t)
			first := a.running.System.Hostname
			add(t, a, "two")
			add(t, a, "three")
			if err := damage(f); err != nil {
				t.Fatal(err)
			}
			checkHistory(t, a, "three", "two", first)
			if s := a.History()[0].Summary; s[0].Section != "system" || s[0].Text == "three" {
				t.Errorf("the summary should come from comparing snapshots: %+v", s)
			}
			if e := add(t, a, "four"); e.ID != 4 {
				t.Errorf("new entry has number %d, want 4", e.ID)
			}
			checkHistory(t, a, "four", "three", "two", first)
			b := New(f, "restart")
			if err := b.Load(); err != nil {
				t.Fatal(err)
			}
			checkHistory(t, b, "four", "three", "two", first)
			if u := b.History()[0].User; u != "admin" {
				t.Errorf("the index was not written again: user %q", u)
			}
		})
	}
}

// The router stopped after a snapshot was written and before the index.
func TestHistoryListsSnapshotNewerThanIndex(t *testing.T) {
	a, f := newFaulty(t)
	first := a.running.System.Hostname
	if err := a.store.saveConfig(a.store.snapshotPath(2), named(a, "two")); err != nil {
		t.Fatal(err)
	}
	// file times run behind the clock, by up to 10 ms on some kernels
	setTime(t, f, a.store.snapshotPath(2), a.History()[len(a.History())-1].Time.Add(-10*time.Millisecond))
	checkHistory(t, a, "two", first)
	add(t, a, "three")
	checkHistory(t, a, "three", "two", first)
}

func setTime(t *testing.T, f *faulty, path string, at time.Time) {
	t.Helper()
	if err := os.Chtimes(f.path(path), at, at); err != nil {
		t.Fatal(err)
	}
}

// 1.3.8 and earlier started a damaged history over at number 1. What is
// left of the old one is not the newest, and is not overwritten either.
func TestHistoryStartedOverKeepsItsOrder(t *testing.T) {
	a, f := newFaulty(t)
	first := a.running.System.Hostname
	for id := 2; id <= 3; id++ {
		if err := a.store.saveConfig(a.store.snapshotPath(id), named(a, fmt.Sprintf("old%d", id))); err != nil {
			t.Fatal(err)
		}
		setTime(t, f, a.store.snapshotPath(id), time.Now().Add(-time.Hour))
	}
	checkHistory(t, a, first)
	if e := add(t, a, "next"); e.ID != 4 {
		t.Errorf("new entry has number %d, want 4", e.ID)
	}
	checkHistory(t, a, "next", first)
	if c, err := a.Snapshot(2); err != nil || c.System.Hostname != "old2" {
		t.Errorf("an old snapshot was overwritten: %v", err)
	}
}

// With the history full, the oldest snapshot goes only once the index no
// longer lists it.
func TestFullHistoryKeepsWhatItLists(t *testing.T) {
	a, f := newFaulty(t)
	for i := 2; i <= maxHistory; i++ {
		add(t, a, fmt.Sprintf("n%d", i))
	}
	f.failWrite(HistoryIndex, true)
	if _, err := a.store.addHistory(named(a, "lost"), nil, "", ""); err == nil {
		t.Fatal("reported success although the index was not written")
	}
	h := a.History()
	if len(h) != maxHistory || h[0].ID != maxHistory || h[maxHistory-1].ID != 1 {
		t.Fatalf("%d entries, %d to %d", len(h), h[len(h)-1].ID, h[0].ID)
	}
	if _, err := a.Snapshot(1); err != nil {
		t.Errorf("the oldest entry is listed and gone: %v", err)
	}
	f.failWrite(HistoryIndex, false)
	add(t, a, "next")
	h = a.History()
	if len(h) != maxHistory || h[maxHistory-1].ID != 2 {
		t.Errorf("%d entries down to %d, want %d down to 2", len(h), h[len(h)-1].ID, maxHistory)
	}
	if _, err := a.Snapshot(1); !os.IsNotExist(err) {
		t.Errorf("the snapshot that dropped out is still there: %v", err)
	}
}

// An entry whose snapshot is gone could be neither shown nor restored.
func TestHistoryLeavesOutLostSnapshots(t *testing.T) {
	a, f := newFaulty(t)
	first := a.running.System.Hostname
	add(t, a, "two")
	add(t, a, "three")
	if err := f.Remove(a.store.snapshotPath(2)); err != nil {
		t.Fatal(err)
	}
	checkHistory(t, a, "three", first)
}

// stopping is a dry system that stops for good after a number of writes and
// removals, like a router that loses power there.
type stopping struct {
	*Dry
	left int
}

func (s *stopping) step() error {
	if s.left == 0 {
		return errors.New("stopped")
	}
	s.left--
	return nil
}

func (s *stopping) WriteFile(path string, data []byte, mode os.FileMode) error {
	if err := s.step(); err != nil {
		return err
	}
	return s.Dry.WriteFile(path, data, mode)
}

func (s *stopping) Remove(path string) error {
	if err := s.step(); err != nil {
		return err
	}
	return s.Dry.Remove(path)
}

// Wherever the router stops while a change is applied, with the history
// full, it starts again with the old or the new settings, and every entry
// the history lists can be restored.
func TestStoppingAnywhereKeepsSettingsAndHistory(t *testing.T) {
	const upstream = "9.9.9.9"
	full, from := newFaulty(t)
	for i := 2; i <= maxHistory; i++ {
		add(t, full, fmt.Sprintf("n%d", i))
	}
	for n := 0; ; n++ {
		root := t.TempDir()
		if err := os.CopyFS(root, os.DirFS(from.Root)); err != nil {
			t.Fatal(err)
		}
		f := &Dry{Root: root}
		a := New(f, "test")
		if err := a.Load(); err != nil {
			t.Fatal(err)
		}
		if err := a.Boot(); err != nil {
			t.Fatal(err)
		}
		old := a.running.Clone()
		c := old.Clone()
		c.DNS.Upstream, c.DNS.Servers = "custom", []string{upstream}
		if err := a.SetCandidate(c); err != nil {
			t.Fatal(err)
		}
		s := &stopping{Dry: f, left: n}
		a.mu.Lock()
		a.sys, a.store.sys = s, s
		a.mu.Unlock()
		_, applyErr := a.Apply()

		b := New(&Dry{Root: f.Root}, "restart")
		if err := b.Load(); err != nil {
			t.Fatalf("stopped after %d steps: %v", n, err)
		}
		isNew := len(b.running.DNS.Servers) == 1 && b.running.DNS.Servers[0] == upstream
		if !isNew && len(config.Diff(old, b.running)) > 0 {
			t.Errorf("stopped after %d steps: neither the old nor the new settings", n)
		}
		if applyErr == nil && !isNew {
			t.Errorf("stopped after %d steps: reported as applied and gone after a restart", n)
		}
		h := b.History()
		if len(h) < maxHistory {
			t.Errorf("stopped after %d steps: %d entries left of %d", n, len(h), maxHistory)
		}
		for _, e := range h {
			if _, err := b.Snapshot(e.ID); err != nil {
				t.Errorf("stopped after %d steps: entry %d is listed and gone", n, e.ID)
			}
		}
		if t.Failed() {
			return
		}
		if s.left > 0 {
			t.Logf("%d steps", n-1)
			if n < 5 {
				t.Fatalf("only %d steps: the test does not reach the saving", n)
			}
			return
		}
	}
}
