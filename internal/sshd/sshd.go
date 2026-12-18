// Package sshd is GateNova's optional SSH service (novad ssh): it opens
// the console menu, the same one as on the router's screen, for
// administrator accounts. It has no account store of its own; every sign-in
// is decided by the web interface's process (internal/api), so passwords,
// two-step codes, lockouts and sign-in alerts are shared with the web
// interface. It offers no port forwarding, agent forwarding, commands or
// file transfer: an interactive terminal only.
package sshd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// Login is the web side's answer to a password: who signed in, or a
// ticket for the second step.
type Login struct {
	Name         string `json:"name"`
	CodeRequired bool   `json:"code_required"`
	Ticket       string `json:"ticket"`
}

// Authenticator decides sign-ins (internal/api's private socket).
type Authenticator interface {
	Password(user, password, ip string) (Login, error)
	Code(ticket, code, ip string) (string, error)
	Key(user string, key ssh.PublicKey, ip string) (string, error)
	// SignedIn records a completed sign-in (Last sign-in).
	SignedIn(user, ip string)
}

// Server is one SSH service.
type Server struct {
	Auth     Authenticator
	HostKeys []ssh.Signer
	KeysOnly bool     // public keys only, no passwords
	Command  []string // what a session runs: novad console
	Version  string
	// Event reports sign-ins and sessions (to the agent's event list).
	Event func(level, text string)
	// MaxSessions bounds connections at once, signed in or not.
	MaxSessions int

	slots chan struct{}
	once  sync.Once
}

// Explicit modern algorithm lists: post-quantum hybrid KEX first, AEAD
// ciphers, ETM SHA-2 MACs, and non-SHA-1 public key algorithms only.
var (
	kex = []string{
		ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP256,
		ssh.KeyExchangeECDHP384, ssh.KeyExchangeECDHP521, ssh.KeyExchangeDH16SHA512, ssh.KeyExchangeDH14SHA256,
	}
	ciphers = []string{
		ssh.CipherChaCha20Poly1305, ssh.CipherAES128GCM, ssh.CipherAES256GCM,
	}
	macs = []string{
		ssh.HMACSHA256ETM, ssh.HMACSHA512ETM,
	}
	pubKeyAlgos = []string{
		ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519,
		ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKECDSA256,
		ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512,
	}
	reTerm = regexp.MustCompile(`^[A-Za-z0-9._+\-]{1,64}$`)
)

const (
	maxSessionsPerConn = 4
	sshIdleTimeout     = 4 * time.Hour
)

func (s *Server) event(level, format string, args ...any) {
	if s.Event != nil {
		s.Event(level, fmt.Sprintf(format, args...))
	}
}

func remoteIP(c ssh.ConnMetadata) string {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return a.IP.String()
	}
	host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	return host
}

func signedIn(name string) *ssh.Permissions {
	return &ssh.Permissions{Extensions: map[string]string{"gatenova-user": name}}
}

// errDenied is what a client sees for any refused attempt: it does not
// say whether the account exists.
var errDenied = errors.New("denied")

func (s *Server) config() *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		Config: ssh.Config{
			KeyExchanges: kex,
			Ciphers:      ciphers,
			MACs:         macs,
		},
		PublicKeyAuthAlgorithms: pubKeyAlgos,
		MaxAuthTries:            4,
		ServerVersion:           "SSH-2.0-GateNova",
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			name, err := s.Auth.Key(c.User(), key, remoteIP(c))
			if err != nil {
				return nil, errDenied
			}
			return signedIn(name), nil
		},
	}
	if s.KeysOnly {
		return cfg
	}
	// The second step, when the account has two-step verification.
	codeStep := func(ticket string) error {
		return &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
			KeyboardInteractiveCallback: func(c ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
				ans, err := ask("", "Two-step verification", []string{"Code from your authenticator app (or a recovery code): "}, []bool{true})
				if err != nil || len(ans) != 1 {
					return nil, errDenied
				}
				name, err := s.Auth.Code(ticket, ans[0], remoteIP(c))
				if err != nil {
					return nil, errDenied
				}
				return signedIn(name), nil
			},
		}}
	}
	password := func(c ssh.ConnMetadata, pw string) (*ssh.Permissions, error) {
		l, err := s.Auth.Password(c.User(), pw, remoteIP(c))
		if err != nil {
			return nil, errDenied
		}
		if l.CodeRequired {
			return nil, codeStep(l.Ticket)
		}
		return signedIn(l.Name), nil
	}
	cfg.PasswordCallback = func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) { return password(c, string(pw)) }
	cfg.KeyboardInteractiveCallback = func(c ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		ans, err := ask("", "", []string{"Password: "}, []bool{false})
		if err != nil || len(ans) != 1 {
			return nil, errDenied
		}
		return password(c, ans[0])
	}
	return cfg
}

// Serve accepts connections until the listener closes.
func (s *Server) Serve(ln net.Listener) error {
	s.once.Do(func() {
		if s.MaxSessions <= 0 {
			s.MaxSessions = 16
		}
		s.slots = make(chan struct{}, s.MaxSessions)
	})
	cfg := s.config()
	for _, k := range s.HostKeys {
		cfg.AddHostKey(k)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		select {
		case s.slots <- struct{}{}:
			go func() {
				defer func() { <-s.slots }()
				s.handle(c, cfg)
			}()
		default:
			c.Close() // too many at once
		}
	}
}

func (s *Server) handle(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	// Sign-in must finish within 30 seconds.
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	defer conn.Close()
	name := conn.Permissions.Extensions["gatenova-user"]
	ip := remoteIP(conn)
	s.Auth.SignedIn(name, ip)
	s.event("info", "SSH sign-in: %s from %s", name, ip)
	defer s.event("info", "SSH session ended for %s from %s", name, ip)
	go ssh.DiscardRequests(reqs) // no port forwarding

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	stopIdle := make(chan struct{})
	defer close(stopIdle)
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-stopIdle:
				return
			case now := <-t.C:
				if now.Sub(time.Unix(0, lastActive.Load())) > sshIdleTimeout {
					_ = conn.Close()
					return
				}
			}
		}
	}()

	sessSlots := make(chan struct{}, maxSessionsPerConn)
	for nc := range chans {
		lastActive.Store(time.Now().UnixNano())
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.Prohibited, "only interactive sessions")
			continue
		}
		select {
		case sessSlots <- struct{}{}:
		default:
			_ = nc.Reject(ssh.ResourceShortage, "too many open sessions")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			<-sessSlots
			continue
		}
		go func() {
			defer func() { <-sessSlots }()
			s.session(ch, creqs, name, &lastActive)
		}()
	}
}

type ptyReq struct {
	Term          string
	Cols, Rows    uint32
	Width, Height uint32
	Modes         string
}

type winReq struct {
	Cols, Rows    uint32
	Width, Height uint32
}

func (s *Server) session(ch ssh.Channel, reqs <-chan *ssh.Request, user string, lastActive *atomic.Int64) {
	defer ch.Close()
	var term = "xterm"
	var size *winReq
	var pt *pty
	var cmd *exec.Cmd
	exited := false
	defer func() {
		if pt != nil {
			pt.Close()
		}
		if cmd != nil && cmd.Process != nil && !exited {
			pid := cmd.Process.Pid
			_ = syscall.Kill(-pid, syscall.SIGHUP)
			go func() {
				time.Sleep(2 * time.Second)
				_ = syscall.Kill(-pid, syscall.SIGTERM)
				time.Sleep(2 * time.Second)
				_ = syscall.Kill(-pid, syscall.SIGKILL)
			}()
		}
	}()
	done := make(chan int, 1)
	for {
		select {
		case code := <-done:
			exited = true
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
			return
		case req, ok := <-reqs:
			if !ok {
				return
			}
			lastActive.Store(time.Now().UnixNano())
			switch req.Type {
			case "pty-req":
				var p ptyReq
				if ssh.Unmarshal(req.Payload, &p) != nil || pt != nil {
					_ = req.Reply(false, nil)
					continue
				}
				if reTerm.MatchString(p.Term) {
					term = p.Term
				}
				size = &winReq{Cols: p.Cols, Rows: p.Rows}
				_ = req.Reply(true, nil)
			case "window-change":
				var w winReq
				if ssh.Unmarshal(req.Payload, &w) == nil {
					size = &w
					if pt != nil {
						pt.resize(w.Rows, w.Cols)
					}
				}
			case "shell":
				if pt != nil {
					_ = req.Reply(false, nil)
					continue
				}
				if size == nil {
					_ = req.Reply(true, nil)
					fmt.Fprint(ch, "GateNova opens the console menu in an interactive terminal: connect with ssh -t.\r\n")
					return
				}
				var err error
				pt, cmd, err = s.start(ch, term, user, size, done, lastActive)
				if err != nil {
					slog.Error("ssh session", "err", err)
					_ = req.Reply(false, nil)
					return
				}
				_ = req.Reply(true, nil)
			case "exec", "subsystem":
				// No commands, no file transfer: the menu (with its Shell) is the
				// way in, so everything goes through one place.
				_ = req.Reply(false, nil)
				fmt.Fprint(ch.Stderr(), "GateNova SSH opens the console menu only. Connect without a command, then choose Shell from the menu for a root shell.\r\n")
				return
			default:
				_ = req.Reply(false, nil) // env, agent and X11 forwarding, ...
			}
		}
	}
}

type activityWriter struct {
	w          io.Writer
	lastActive *atomic.Int64
}

func (a activityWriter) Write(p []byte) (int, error) {
	a.lastActive.Store(time.Now().UnixNano())
	return a.w.Write(p)
}

// start runs the console menu on a new pseudo-terminal.
func (s *Server) start(ch ssh.Channel, term, user string, size *winReq, done chan<- int, lastActive *atomic.Int64) (*pty, *exec.Cmd, error) {
	if len(s.Command) == 0 {
		return nil, nil, errors.New("ssh session command is not configured")
	}
	pt, err := openPTY()
	if err != nil {
		return nil, nil, err
	}
	pt.resize(size.Rows, size.Cols)
	cmd := exec.Command(s.Command[0], s.Command[1:]...)
	cmd.Env = []string{"TERM=" + term, "HOME=/root", "USER=root", "LOGNAME=root", "SHELL=/bin/bash",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"GATENOVA_SSH=1", "GATENOVA_SSH_USER=" + user}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = pt.tty, pt.tty, pt.tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		pt.Close()
		return nil, nil, err
	}
	pt.tty.Close() // the child holds it now
	pt.tty = nil
	go func() { _, _ = io.Copy(activityWriter{pt.master, lastActive}, ch) }()
	go func() {
		_, _ = io.Copy(ch, pt.master) // ends when the console exits (EIO)
		code := 0
		if err := cmd.Wait(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				code = 1
			}
		}
		done <- code
	}()
	return pt, cmd, nil
}

// LoadHostKey reads the service's host key, making an Ed25519 one the
// first time (kept on the settings partition, so it survives updates).
func LoadHostKey(dir string) (ssh.Signer, error) {
	path := filepath.Join(dir, "ssh_host_ed25519_key")
	b, err := os.ReadFile(path)
	if err == nil {
		return ssh.ParsePrivateKey(b)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	blk, err := ssh.MarshalPrivateKey(priv, "gatenova")
	if err != nil {
		return nil, err
	}
	if err := writeFileSync(path+".tmp", pem.EncodeToMemory(blk), 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	_ = writeFileSync(path+".pub", ssh.MarshalAuthorizedKey(signer.PublicKey()), 0o644)
	return signer, nil
}

func writeFileSync(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
