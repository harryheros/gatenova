package agent

import (
	"fmt"
	"sync"
	"time"
)

type Level string

const (
	LevelInfo    Level = "info"
	LevelSuccess Level = "success"
	LevelWarn    Level = "warn"
	LevelError   Level = "error"
)

type Event struct {
	ID    int64     `json:"id"`
	Time  time.Time `json:"time"`
	Level Level     `json:"level"`
	Text  string    `json:"text"`
}

// Events is a small in-memory ring of recent happenings shown on the
// dashboard. Full logs stay in the journal.
type Events struct {
	mu   sync.Mutex
	next int64
	buf  []Event
}

const maxEvents = 300

func NewEvents() *Events { return &Events{} }

func (e *Events) Add(level Level, format string, args ...any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.next++
	e.buf = append(e.buf, Event{ID: e.next, Time: time.Now().UTC(), Level: level, Text: fmt.Sprintf(format, args...)})
	if len(e.buf) > maxEvents {
		e.buf = e.buf[len(e.buf)-maxEvents:]
	}
}

// List returns events newest first.
func (e *Events) List(limit int) []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []Event{}
	for i := len(e.buf) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, e.buf[i])
	}
	return out
}

// Clear empties the in-memory operational event ring.
func (e *Events) Clear() {
	e.mu.Lock()
	e.buf = nil
	e.mu.Unlock()
}
