package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"gatenova/internal/config"
)

// The journal (services, the agent and the kernel, including firewall log
// lines) is copied to a remote log server as RFC 5424 syslog.
type syslogState struct {
	mu     sync.Mutex
	cfg    config.Syslog
	host   string
	cancel context.CancelFunc
}

func (a *Agent) applySyslog(cfg config.Syslog, host string) {
	s := a.syslog
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg == cfg && s.host == host && (s.cancel != nil) == cfg.Enabled {
		return
	}
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	s.cfg = cfg
	s.host = host
	if !cfg.Enabled || a.sys.DryRun() {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go func() {
		for ctx.Err() == nil {
			cmd := exec.CommandContext(ctx, "journalctl", "-f", "-o", "json", "-n", "0")
			out, err := cmd.StdoutPipe()
			if err == nil && cmd.Start() == nil {
				if err := forwardSyslog(ctx, cfg, host, out); err != nil && ctx.Err() == nil {
					slog.Warn("remote syslog", "err", err)
				}
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
			select {
			case <-ctx.Done():
			case <-time.After(10 * time.Second):
			}
		}
	}()
}

// forwardSyslog sends every journal line from src until it ends, the
// connection fails or ctx is cancelled.
func forwardSyslog(ctx context.Context, cfg config.Syslog, host string, src io.Reader) error {
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, cfg.Protocol, net.JoinHostPort(cfg.Server, strconv.Itoa(cfg.Port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		msg, ok := formatSyslog(sc.Bytes(), host, cfg.Protocol == "tcp")
		if !ok {
			continue
		}
		if _, err := conn.Write(msg); err != nil {
			return err
		}
	}
	return sc.Err()
}

type journalEntry struct {
	Realtime string          `json:"__REALTIME_TIMESTAMP"`
	Priority string          `json:"PRIORITY"`
	Facility string          `json:"SYSLOG_FACILITY"`
	Ident    string          `json:"SYSLOG_IDENTIFIER"`
	PID      string          `json:"_PID"`
	Message  json.RawMessage `json:"MESSAGE"`
}

func formatSyslog(line []byte, host string, tcp bool) ([]byte, bool) {
	var e journalEntry
	if json.Unmarshal(line, &e) != nil {
		return nil, false
	}
	var msg string
	if json.Unmarshal(e.Message, &msg) != nil {
		var raw []byte
		var nums []int
		if json.Unmarshal(e.Message, &nums) != nil {
			return nil, false
		}
		for _, n := range nums {
			raw = append(raw, byte(n))
		}
		msg = string(raw)
	}
	us, _ := strconv.ParseInt(e.Realtime, 10, 64)
	ts := time.UnixMicro(us).UTC().Format("2006-01-02T15:04:05.999999Z")
	sev, err := strconv.Atoi(e.Priority)
	if err != nil || sev < 0 || sev > 7 {
		sev = 6
	}
	fac, err := strconv.Atoi(e.Facility)
	if err != nil || fac < 0 || fac > 23 {
		fac = 1
	}
	nil1 := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	out := fmt.Sprintf("<%d>1 %s %s %s %s - - %s", fac*8+sev, ts, nil1(host), nil1(e.Ident), nil1(e.PID), msg)
	if tcp {
		out = fmt.Sprintf("%d %s", len(out), out)
	}
	return []byte(out), true
}
