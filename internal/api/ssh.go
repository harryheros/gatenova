package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSH access (novad ssh) signs in with the router's own accounts. The SSH
// service runs as root and has no account store of its own: it asks this
// process over a private socket, so passwords, two-step codes, lockouts and
// sign-in alerts work exactly as for the web interface, and users.json has
// a single writer. Only administrators may use SSH.

// maxSSHKeys bounds the public keys one account can hold.
const maxSSHKeys = 20

// SSHKey describes a public key added to an account.
type SSHKey struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"` // SHA256:..., as ssh-keygen -l prints it
	Comment     string `json:"comment"`
}

var errNotAdmin = errors.New("read-only accounts cannot use SSH")

func describeKey(line string) (SSHKey, ssh.PublicKey, error) {
	pk, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return SSHKey{}, nil, err
	}
	return SSHKey{Type: pk.Type(), Fingerprint: ssh.FingerprintSHA256(pk), Comment: comment}, pk, nil
}

// SSHKeys lists the public keys of an account.
func (a *Auth) SSHKeys(name string) []SSHKey {
	a.fmu.Lock()
	f, err := a.load()
	a.fmu.Unlock()
	out := []SSHKey{}
	if err != nil {
		return out
	}
	if u := find(f, normName(name)); u != nil {
		for _, line := range u.SSHKeys {
			if k, _, err := describeKey(line); err == nil {
				out = append(out, k)
			}
		}
	}
	return out
}

var allowedSSHKeyTypes = map[string]bool{
	ssh.KeyAlgoED25519:    true,
	ssh.KeyAlgoSKED25519:  true,
	ssh.KeyAlgoECDSA256:   true,
	ssh.KeyAlgoECDSA384:   true,
	ssh.KeyAlgoECDSA521:   true,
	ssh.KeyAlgoSKECDSA256: true,
	ssh.KeyAlgoRSA:        true,
}

// AddSSHKey adds a public key in authorized_keys form ("ssh-ed25519 AAAA...
// comment") to an account. Options before the key are not accepted.
func (a *Auth) AddSSHKey(name, line string) (SSHKey, error) {
	line = strings.TrimSpace(line)
	pk, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(options) > 0 || len(strings.TrimSpace(string(rest))) > 0 {
		return SSHKey{}, errors.New("Paste one SSH public key (starting with ssh-ed25519, ecdsa-sha2-..., or ssh-rsa).")
	}
	if !allowedSSHKeyTypes[pk.Type()] {
		return SSHKey{}, fmt.Errorf("Unsupported SSH key type %q. Use Ed25519, ECDSA, or RSA.", pk.Type())
	}
	if pk.Type() == ssh.KeyAlgoRSA {
		if ck, ok := pk.(ssh.CryptoPublicKey); ok {
			if rk, ok := ck.CryptoPublicKey().(interface{ Size() int }); ok && rk.Size()*8 < 2048 {
				return SSHKey{}, errors.New("RSA keys must be at least 2048 bits. Use a longer RSA key or an Ed25519 key.")
			}
		}
	}
	cleanComment := sanitizeComment(comment)
	key := SSHKey{Type: pk.Type(), Fingerprint: ssh.FingerprintSHA256(pk), Comment: cleanComment}
	stored := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
	if cleanComment != "" {
		stored += " " + cleanComment
	}
	err = a.update(func(f *usersFile) error {
		u := find(f, normName(name))
		if u == nil {
			return ErrNoUser
		}
		if u.Role != RoleAdmin {
			return errNotAdmin
		}
		for _, l := range u.SSHKeys {
			if k, _, err := describeKey(l); err == nil && k.Fingerprint == key.Fingerprint {
				return errors.New("SSH key is already added.")
			}
		}
		if len(u.SSHKeys) >= maxSSHKeys {
			return fmt.Errorf("An account can have at most %d SSH keys.", maxSSHKeys)
		}
		u.SSHKeys = append(u.SSHKeys, stored)
		return nil
	})
	return key, err
}

func sanitizeComment(c string) string {
	clean := strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, c))
	if r := []rune(clean); len(r) > 128 {
		return string(r[:128])
	}
	return clean
}

// RemoveSSHKey removes a key by its fingerprint.
func (a *Auth) RemoveSSHKey(name, fingerprint string) error {
	return a.update(func(f *usersFile) error {
		u := find(f, normName(name))
		if u == nil {
			return ErrNoUser
		}
		before := len(u.SSHKeys)
		u.SSHKeys = slices.DeleteFunc(u.SSHKeys, func(l string) bool {
			k, _, err := describeKey(l)
			return err == nil && k.Fingerprint == fingerprint
		})
		if len(u.SSHKeys) == before {
			return errors.New("no such key")
		}
		return nil
	})
}

// CheckSSHKey reports the administrator account name holds the key.
func (a *Auth) CheckSSHKey(name string, key ssh.PublicKey) (Account, bool) {
	a.fmu.Lock()
	f, err := a.load()
	a.fmu.Unlock()
	if err != nil {
		return Account{}, false
	}
	u := find(f, normName(name))
	if u == nil || u.Role != RoleAdmin {
		return Account{}, false
	}
	want := key.Marshal()
	for _, line := range u.SSHKeys {
		if _, pk, err := describeKey(line); err == nil && string(pk.Marshal()) == string(want) {
			return u.account(), true
		}
	}
	return Account{}, false
}

// --- the web interface: an administrator's own keys ---------------------

func (s *Server) handleSSHKeys(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.auth.SSHKeys(accountOf(r).Name))
}

func (s *Server) handleSSHKeyAdd(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key string `json:"key"`
	}
	if !decode(w, r, &body) {
		return
	}
	acct := accountOf(r)
	k, err := s.auth.AddSSHKey(acct.Name, body.Key)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, acct, "ssh_key_add", "ok", k.Fingerprint)
	s.event("info", fmt.Sprintf("SSH key %s added to %s from %s", k.Fingerprint, acct.Name, clientIP(r)))
	writeJSON(w, 200, s.auth.SSHKeys(acct.Name))
}

func (s *Server) handleSSHKeyRemove(w http.ResponseWriter, r *http.Request) {
	acct := accountOf(r)
	fp := r.URL.Query().Get("fingerprint")
	if err := s.auth.RemoveSSHKey(acct.Name, fp); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, acct, "ssh_key_remove", "ok", fp)
	s.event("info", fmt.Sprintf("SSH key %s removed from %s", fp, acct.Name))
	writeJSON(w, 200, s.auth.SSHKeys(acct.Name))
}

// --- the private socket for novad ssh -------------------------------------

// SSHLogin is the answer to a password: who signed in, or the ticket for
// the second step.
type SSHLogin struct {
	Name         string `json:"name,omitempty"`
	CodeRequired bool   `json:"code_required,omitempty"`
	Ticket       string `json:"ticket,omitempty"`
}

// SSHAuthHandler answers novad ssh. Every request names the client's
// address, which the lockout counts by, as for the web interface.
func (s *Server) SSHAuthHandler() http.Handler {
	m := http.NewServeMux()
	fail := func(w http.ResponseWriter, err error) {
		code := 401
		switch {
		case errors.Is(err, ErrLocked):
			code = 429
		case errors.Is(err, errNotAdmin):
			code = 403
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
	}
	m.HandleFunc("POST /ssh/password", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ User, Password, IP string }
		if !decode(w, r, &q) {
			return
		}
		if net.ParseIP(q.IP) == nil {
			writeJSON(w, 400, map[string]string{"error": "bad address"})
			return
		}
		acct, err := s.auth.Check(q.User, q.Password, q.IP)
		if err != nil {
			s.audit.record(AuditEntry{User: normName(q.User), IP: q.IP, Via: "ssh", Action: "ssh_login", Outcome: "denied", Detail: err.Error()})
			if errors.Is(err, ErrBadPassword) {
				s.eventKind("warn", "Failed SSH sign-in from "+q.IP, "login_failed", q.IP)
			}
			fail(w, err)
			return
		}
		if acct.Role != RoleAdmin {
			s.audit.record(AuditEntry{User: acct.Name, Role: acct.Role, IP: q.IP, Via: "ssh", Action: "ssh_login", Outcome: "denied", Detail: "read-only account"})
			s.event("warn", "SSH sign-in refused for read-only account "+acct.Name+" from "+q.IP)
			fail(w, errNotAdmin)
			return
		}
		if acct.TOTP {
			writeJSON(w, 200, SSHLogin{CodeRequired: true, Ticket: s.auth.NewTicket(acct.Name, q.IP)})
			return
		}
		s.audit.record(AuditEntry{User: acct.Name, Role: acct.Role, IP: q.IP, Via: "ssh", Action: "ssh_login", Outcome: "ok", Detail: "password"})
		writeJSON(w, 200, SSHLogin{Name: acct.Name})
	})
	m.HandleFunc("POST /ssh/code", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Ticket, Code, IP string }
		if !decode(w, r, &q) {
			return
		}
		if net.ParseIP(q.IP) == nil {
			writeJSON(w, 400, map[string]string{"error": "bad address"})
			return
		}
		acct, err := s.auth.VerifyTicket(q.Ticket, strings.TrimSpace(q.Code), q.IP)
		if err != nil {
			if errors.Is(err, ErrBadCode) {
				s.eventKind("warn", "Failed SSH sign-in (two-step code) from "+q.IP, "login_failed", q.IP)
			}
			fail(w, err)
			return
		}
		if acct.Role != RoleAdmin {
			s.event("warn", "SSH sign-in refused for read-only account "+acct.Name+" from "+q.IP)
			fail(w, errNotAdmin)
			return
		}
		writeJSON(w, 200, SSHLogin{Name: acct.Name})
	})
	m.HandleFunc("POST /ssh/key", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ User, Key, IP string }
		if !decode(w, r, &q) {
			return
		}
		if net.ParseIP(q.IP) == nil {
			writeJSON(w, 400, map[string]string{"error": "bad address"})
			return
		}
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(q.Key))
		if err != nil {
			fail(w, ErrBadPassword)
			return
		}
		// A client offers each of its keys in turn: a key that is not on the
		// account is not a failed sign-in, unless the address is locked out.
		if err := s.auth.gate(clientKey(q.IP), time.Now()); err != nil {
			fail(w, err)
			return
		}
		acct, ok := s.auth.CheckSSHKey(q.User, pk)
		if !ok {
			fail(w, ErrBadPassword)
			return
		}
		writeJSON(w, 200, SSHLogin{Name: acct.Name})
	})
	// Only once the connection is fully signed in (for a key, after the
	// client proved it holds it) is it recorded as the account's sign-in.
	m.HandleFunc("POST /ssh/signed-in", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ User, IP string }
		if !decode(w, r, &q) {
			return
		}
		if _, ok := s.auth.Account(q.User); !ok {
			writeJSON(w, 404, map[string]string{"error": ErrNoUser.Error()})
			return
		}
		s.auth.RecordLogin(q.User)
		writeJSON(w, 200, map[string]string{})
	})
	return m
}

// ServeSSHAuth listens on a Unix socket only its owner (this service's
// user) and root can use.
func (s *Server) ServeSSHAuth(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return err
	}
	slog.Info("ssh sign-in socket", "path", path)
	srv := &http.Server{Handler: s.SSHAuthHandler(), ReadHeaderTimeout: 5 * time.Second}
	return srv.Serve(ln)
}
