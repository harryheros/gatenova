package api

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	pbkdf2Iter  = 600_000
	sessionIdle = 4 * time.Hour
	sessionMax  = 24 * time.Hour
	ticketLife  = 5 * time.Minute
	minPassword = 8
	maxPassword = 256
	cookieName  = "gn_session"

	RoleAdmin  = "admin"  // changes settings
	RoleViewer = "viewer" // looks, runs diagnostics, manages only itself
)

// User is one account as stored on disk. Passwords are PBKDF2 hashes;
// recovery codes are SHA-256 hashes and are removed when used.
type User struct {
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	Algo      string    `json:"algo"`
	Iter      int       `json:"iter"`
	Salt      string    `json:"salt"`
	Hash      string    `json:"hash"`
	TOTP      string    `json:"totp,omitempty"` // base32 secret
	LastStep  int64     `json:"last_step,omitempty"`
	Recovery  []string  `json:"recovery,omitempty"`
	Created   time.Time `json:"created"`
	LastLogin time.Time `json:"last_login,omitzero"`
	// SSHKeys are public keys in authorized_keys form (administrators).
	SSHKeys []string `json:"ssh_keys,omitempty"`
}

type usersFile struct {
	Version int    `json:"version"`
	Users   []User `json:"users"`
}

// Account is what callers and the UI see of a user.
type Account struct {
	Name    string    `json:"name"`
	Role    string    `json:"role"`
	TOTP    bool      `json:"totp"`
	Created time.Time `json:"created"`
	// LastLogin is the last successful sign-in, web or SSH.
	LastLogin time.Time `json:"last_login,omitzero"`
	// IP and Since describe the signed-in user's own session (only in the
	// sign-in state).
	IP    string    `json:"ip,omitempty"`
	Since time.Time `json:"since,omitzero"`
}

func (u *User) account() Account {
	return Account{Name: u.Name, Role: u.Role, TOTP: u.TOTP != "", Created: u.Created, LastLogin: u.LastLogin}
}

type session struct {
	user     string
	created  time.Time
	lastSeen time.Time
	ip       string
}

type ticket struct {
	user     string
	ip       string
	expires  time.Time
	attempts int
}

type failure struct {
	count int
	until time.Time
	last  time.Time
}

const (
	// Password checks are deliberately slow; never run more than this many
	// at once, so a flood of sign-in attempts cannot starve the router.
	maxConcurrentChecks = 2
	// Across all clients: more failures than this per minute pauses
	// sign-in for everyone for a short while (IPv6 makes per-address
	// limits easy to dodge).
	globalFailLimit = 30
)

var (
	ErrWeakPassword = errors.New("password must be at least 8 characters")
	ErrBadPassword  = errors.New("incorrect username or password")
	ErrLocked       = errors.New("too many attempts; try again shortly")
	ErrAlreadySetUp = errors.New("an admin account already exists")
	ErrBadName      = errors.New("usernames use lowercase letters, digits, dots, dashes and underscores, starting with a letter")
	ErrBadRole      = errors.New("role must be admin or viewer")
	ErrUserExists   = errors.New("that username is taken")
	ErrNoUser       = errors.New("no such user")
	ErrLastAdmin    = errors.New("at least one admin account must remain")
	ErrBadCode      = errors.New("incorrect or expired code")
	ErrNoTOTPSetup  = errors.New("start two-step verification setup first")
	ErrTOTPAlready  = errors.New("two-step verification is already enabled; disable it first")
)

var reUser = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)

// Auth keeps the accounts in users.json next to the API's other data, so
// the console can reset sign-in by deleting the file.
type Auth struct {
	path, legacy string

	fmu sync.Mutex // serialises read-modify-write of the file

	mu         sync.Mutex
	sessions   map[string]*session
	tickets    map[string]*ticket
	pending    map[string]string // user -> TOTP secret awaiting its first code
	failures   map[string]*failure
	recentFail []time.Time
	pausedTill time.Time
	slots      chan struct{}
}

func NewAuth(dir string) *Auth {
	return &Auth{path: filepath.Join(dir, "users.json"), legacy: filepath.Join(dir, "admin.json"),
		sessions: map[string]*session{}, tickets: map[string]*ticket{}, pending: map[string]string{},
		failures: map[string]*failure{}, slots: make(chan struct{}, maxConcurrentChecks)}
}

// clientKey groups IPv6 clients by /64: one device can use many addresses.
func clientKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

func normName(n string) string { return strings.ToLower(strings.TrimSpace(n)) }

func (a *Auth) SetupRequired() bool {
	_, err1 := os.Stat(a.path)
	_, err2 := os.Stat(a.legacy)
	return os.IsNotExist(err1) && os.IsNotExist(err2)
}

// load reads the accounts, turning the single-password file of earlier
// builds into an "admin" account on the way.
func (a *Auth) load() (*usersFile, error) {
	b, err := os.ReadFile(a.path)
	if os.IsNotExist(err) {
		lb, lerr := os.ReadFile(a.legacy)
		if lerr != nil {
			return &usersFile{Version: 1}, nil
		}
		var u User
		if json.Unmarshal(lb, &u) != nil {
			return nil, errors.New("unreadable legacy password file")
		}
		u.Name, u.Role, u.Created = "admin", RoleAdmin, time.Now().UTC()
		f := &usersFile{Version: 1, Users: []User{u}}
		if err := a.save(f, false); err != nil {
			return nil, err
		}
		_ = os.Remove(a.legacy)
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	var f usersFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

// save writes atomically. With exclusive set it fails if the file exists,
// so exactly one of two racing first-run requests wins.
func (a *Auth) save(f *usersFile, exclusive bool) error {
	b, _ := json.MarshalIndent(f, "", "  ")
	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(a.path), ".users-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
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
	if exclusive {
		if err := os.Link(tmp.Name(), a.path); err != nil {
			if os.IsExist(err) {
				return ErrAlreadySetUp
			}
			return err
		}
		return nil
	}
	return os.Rename(tmp.Name(), a.path)
}

// update runs fn on the accounts and saves the result.
func (a *Auth) update(fn func(f *usersFile) error) error {
	a.fmu.Lock()
	defer a.fmu.Unlock()
	f, err := a.load()
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		return err
	}
	return a.save(f, false)
}

func find(f *usersFile, name string) *User {
	for i := range f.Users {
		if f.Users[i].Name == name {
			return &f.Users[i]
		}
	}
	return nil
}

func hashPassword(u *User, pw string) error {
	if len(pw) < minPassword || len(pw) > maxPassword {
		return ErrWeakPassword
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	h, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iter, 32)
	if err != nil {
		return err
	}
	u.Algo, u.Iter = "pbkdf2-sha256", pbkdf2Iter
	u.Salt, u.Hash = base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(h)
	return nil
}

// endSessions signs a user out everywhere and invalidates pending
// two-step sign-in tickets and setup secrets.
func (a *Auth) endSessions(name string) {
	name = normName(name)
	a.mu.Lock()
	defer a.mu.Unlock()
	for t, s := range a.sessions {
		if s.user == name {
			delete(a.sessions, t)
		}
	}
	for tk, t := range a.tickets {
		if t.user == name {
			delete(a.tickets, tk)
		}
	}
	delete(a.pending, name)
}

// SetupFirst creates the first account, an admin.
func (a *Auth) SetupFirst(name, pw string) error {
	name = normName(name)
	if !reUser.MatchString(name) {
		return ErrBadName
	}
	if !a.SetupRequired() {
		return ErrAlreadySetUp
	}
	u := User{Name: name, Role: RoleAdmin, Created: time.Now().UTC()}
	if err := hashPassword(&u, pw); err != nil {
		return err
	}
	a.fmu.Lock()
	defer a.fmu.Unlock()
	return a.save(&usersFile{Version: 1, Users: []User{u}}, true)
}

func (a *Auth) Users() []Account {
	a.fmu.Lock()
	f, err := a.load()
	a.fmu.Unlock()
	out := []Account{}
	if err != nil {
		return out
	}
	for i := range f.Users {
		out = append(out, f.Users[i].account())
	}
	return out
}

func (a *Auth) Account(name string) (Account, bool) {
	for _, u := range a.Users() {
		if u.Name == name {
			return u, true
		}
	}
	return Account{}, false
}

func (a *Auth) CreateUser(name, role, pw string) error {
	name = normName(name)
	if !reUser.MatchString(name) {
		return ErrBadName
	}
	if role != RoleAdmin && role != RoleViewer {
		return ErrBadRole
	}
	u := User{Name: name, Role: role, Created: time.Now().UTC()}
	if err := hashPassword(&u, pw); err != nil {
		return err
	}
	return a.update(func(f *usersFile) error {
		if find(f, name) != nil {
			return ErrUserExists
		}
		f.Users = append(f.Users, u)
		return nil
	})
}

func admins(f *usersFile) int {
	n := 0
	for _, u := range f.Users {
		if u.Role == RoleAdmin {
			n++
		}
	}
	return n
}

// UpdateUser changes the role and/or password, or turns two-step
// verification off. Any change signs the user out everywhere.
func (a *Auth) UpdateUser(name string, role, pw *string, resetTOTP bool) error {
	name = normName(name)
	err := a.update(func(f *usersFile) error {
		u := find(f, name)
		if u == nil {
			return ErrNoUser
		}
		if role != nil {
			if *role != RoleAdmin && *role != RoleViewer {
				return ErrBadRole
			}
			if u.Role == RoleAdmin && *role != RoleAdmin && admins(f) == 1 {
				return ErrLastAdmin
			}
			u.Role = *role
		}
		if pw != nil {
			if err := hashPassword(u, *pw); err != nil {
				return err
			}
		}
		if resetTOTP {
			u.TOTP, u.Recovery, u.LastStep = "", nil, 0
		}
		return nil
	})
	if err == nil {
		a.endSessions(name)
	}
	return err
}

func (a *Auth) ChangePassword(name, pw string) error { return a.UpdateUser(name, nil, &pw, false) }

func (a *Auth) DeleteUser(name string) error {
	name = normName(name)
	err := a.update(func(f *usersFile) error {
		u := find(f, name)
		if u == nil {
			return ErrNoUser
		}
		if u.Role == RoleAdmin && admins(f) == 1 {
			return ErrLastAdmin
		}
		f.Users = slices.DeleteFunc(f.Users, func(x User) bool { return x.Name == name })
		return nil
	})
	if err == nil {
		a.endSessions(name)
	}
	return err
}

// gate applies the per-client lockout and the global pause.
func (a *Auth) gate(key string, now time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if f := a.failures[key]; f != nil && now.Before(f.until) {
		return ErrLocked
	}
	if now.Before(a.pausedTill) {
		return ErrLocked
	}
	return nil
}

func (a *Auth) fail(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	a.pruneLocked(now)
	f := a.failures[key]
	if f == nil {
		f = &failure{}
		a.failures[key] = f
	}
	f.count++
	f.last = now
	if f.count >= 5 {
		// 30 s, doubling, capped at 15 minutes.
		d := 30 * time.Second << min(f.count-5, 5)
		f.until = now.Add(d)
	}
	a.recentFail = append(a.recentFail, now)
	if len(a.recentFail) > globalFailLimit {
		a.pausedTill = now.Add(30 * time.Second)
	}
}

func (a *Auth) succeed(key string) {
	a.mu.Lock()
	delete(a.failures, key)
	a.mu.Unlock()
}

// dummy is hashed when the user does not exist, so timing does not tell
// which usernames are real.
var dummy = User{Algo: "pbkdf2-sha256", Iter: pbkdf2Iter, Salt: "AAAAAAAAAAAAAAAAAAAAAA==", Hash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}

// Check verifies a username and password. When the account uses two-step
// verification the caller must still ask for a code (Account.TOTP).
func (a *Auth) Check(name, pw, ip string) (Account, error) {
	key := clientKey(ip)
	if err := a.gate(key, time.Now()); err != nil {
		return Account{}, err
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	case <-time.After(3 * time.Second):
		return Account{}, ErrLocked
	}
	a.fmu.Lock()
	f, err := a.load()
	a.fmu.Unlock()
	if err != nil {
		return Account{}, ErrBadPassword
	}
	u := find(f, normName(name))
	target := u
	if target == nil {
		target = &dummy
	}
	salt, _ := base64.StdEncoding.DecodeString(target.Salt)
	want, _ := base64.StdEncoding.DecodeString(target.Hash)
	got, err := pbkdf2.Key(sha256.New, pw, salt, target.Iter, len(want))
	if u != nil && err == nil && len(want) > 0 && subtle.ConstantTimeCompare(got, want) == 1 {
		a.succeed(key)
		return u.account(), nil
	}
	a.fail(key)
	return Account{}, ErrBadPassword
}

func randToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// NewTicket is the proof that the password was right, waiting for the
// second step. It is bound to the client address and lives 5 minutes.
func (a *Auth) NewTicket(name, ip string) string {
	t := randToken()
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for k, v := range a.tickets {
		if now.After(v.expires) {
			delete(a.tickets, k)
		}
	}
	a.tickets[t] = &ticket{user: name, ip: ip, expires: now.Add(ticketLife)}
	return t
}

// VerifyTicket finishes a two-step sign-in with an authenticator code or a
// recovery code. A ticket allows up to 3 attempts from the same IP before
// being invalidated, and is always deleted on success, expiry, or IP mismatch.
func (a *Auth) VerifyTicket(tk, code, ip string) (Account, error) {
	key := clientKey(ip)
	now := time.Now()
	if err := a.gate(key, now); err != nil {
		return Account{}, err
	}
	a.mu.Lock()
	t := a.tickets[tk]
	if t == nil || now.After(t.expires) || t.ip != ip {
		delete(a.tickets, tk)
		a.mu.Unlock()
		a.fail(key)
		return Account{}, ErrBadCode
	}
	t.attempts++
	exhausted := t.attempts >= 3
	if exhausted {
		delete(a.tickets, tk)
	}
	user := t.user
	a.mu.Unlock()

	var acct Account
	err := a.update(func(f *usersFile) error {
		u := find(f, user)
		if u == nil || u.TOTP == "" {
			return ErrBadCode
		}
		if step, ok := checkTOTP(u.TOTP, code, now, u.LastStep); ok {
			u.LastStep = step
		} else if i := slices.Index(u.Recovery, hashCode(code)); i >= 0 {
			u.Recovery = slices.Delete(u.Recovery, i, i+1)
		} else {
			return ErrBadCode
		}
		acct = u.account()
		return nil
	})
	if err != nil {
		a.fail(key)
		return Account{}, ErrBadCode
	}
	a.mu.Lock()
	delete(a.tickets, tk)
	a.mu.Unlock()
	a.succeed(key)
	return acct, nil
}

// StartTOTP makes a secret for the user to scan; it is kept only in memory
// until EnableTOTP sees a valid code from it. Refuses to overwrite active 2FA.
func (a *Auth) StartTOTP(name, host string) (secret, uri string, err error) {
	name = normName(name)
	if acct, ok := a.Account(name); !ok {
		return "", "", ErrNoUser
	} else if acct.TOTP {
		return "", "", ErrTOTPAlready
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	secret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	a.mu.Lock()
	a.pending[name] = secret
	a.mu.Unlock()
	label := url.PathEscape("GateNova:" + name + "@" + host)
	q := url.Values{"secret": {secret}, "issuer": {"GateNova"}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return secret, "otpauth://totp/" + label + "?" + q.Encode(), nil
}

// EnableTOTP turns two-step verification on and returns ten single-use
// recovery codes, shown once.
func (a *Auth) EnableTOTP(name, code string) ([]string, error) {
	name = normName(name)
	a.mu.Lock()
	secret := a.pending[name]
	a.mu.Unlock()
	if secret == "" {
		return nil, ErrNoTOTPSetup
	}
	step, ok := checkTOTP(secret, code, time.Now(), 0)
	if !ok {
		return nil, ErrBadCode
	}
	codes := make([]string, 10)
	hashes := make([]string, 10)
	for i := range codes {
		b := make([]byte, 5)
		_, _ = rand.Read(b)
		s := strings.ToLower(base32.StdEncoding.EncodeToString(b))
		codes[i] = s[:4] + "-" + s[4:8]
		hashes[i] = hashCode(codes[i])
	}
	err := a.update(func(f *usersFile) error {
		u := find(f, name)
		if u == nil {
			return ErrNoUser
		}
		if u.TOTP != "" {
			return ErrTOTPAlready
		}
		u.TOTP, u.LastStep, u.Recovery = secret, step, hashes
		return nil
	})
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	delete(a.pending, name)
	a.mu.Unlock()
	return codes, nil
}

func hashCode(c string) string {
	c = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(c), " ", ""))
	h := sha256.Sum256([]byte(c))
	return hex.EncodeToString(h[:])
}

// totpCode is RFC 6238 with HMAC-SHA1.
func totpCode(secret []byte, step int64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, v%mod)
}

// checkTOTP accepts the current code and one step either side (clock
// drift), never a step at or before the last one used.
func checkTOTP(secret, code string, now time.Time, last int64) (int64, bool) {
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if err != nil || len(code) != 6 {
		return 0, false
	}
	cur := now.Unix() / 30
	for _, s := range []int64{cur - 1, cur, cur + 1} {
		if s > last && subtle.ConstantTimeCompare([]byte(totpCode(raw, s, 6)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

func (a *Auth) NewSession(name, ip string) string {
	tok := randToken()
	now := time.Now()
	a.mu.Lock()
	a.pruneLocked(now)
	a.sessions[tok] = &session{user: name, created: now, lastSeen: now, ip: ip}
	a.mu.Unlock()
	return tok
}

// pruneLocked drops expired sessions and stale failure records so the
// maps cannot grow without bound.
func (a *Auth) pruneLocked(now time.Time) {
	for t, s := range a.sessions {
		if now.Sub(s.lastSeen) > sessionIdle || now.Sub(s.created) > sessionMax {
			delete(a.sessions, t)
		}
	}
	for k, f := range a.failures {
		if now.After(f.until) && now.Sub(f.last) > time.Hour {
			delete(a.failures, k)
		}
	}
	i := 0
	for i < len(a.recentFail) && now.Sub(a.recentFail[i]) > time.Minute {
		i++
	}
	a.recentFail = a.recentFail[i:]
}

// Session returns the signed-in account, refreshing the idle timer. The
// role is read from disk so a change applies at once.
func (a *Auth) Session(tok string) (Account, bool) {
	if tok == "" {
		return Account{}, false
	}
	// A console reset removes the file: drop all sessions.
	if a.SetupRequired() {
		a.mu.Lock()
		a.sessions = map[string]*session{}
		a.mu.Unlock()
		return Account{}, false
	}
	a.mu.Lock()
	s := a.sessions[tok]
	now := time.Now()
	if s == nil || now.Sub(s.lastSeen) > sessionIdle || now.Sub(s.created) > sessionMax {
		delete(a.sessions, tok)
		a.mu.Unlock()
		return Account{}, false
	}
	s.lastSeen = now
	name, started := s.user, s.created
	a.mu.Unlock()
	acct, ok := a.Account(name)
	acct.Since = started
	if !ok {
		a.EndSession(tok)
	}
	return acct, ok
}

func (a *Auth) Valid(tok string) bool {
	_, ok := a.Session(tok)
	return ok
}

func (a *Auth) EndSession(tok string) {
	a.mu.Lock()
	delete(a.sessions, tok)
	a.mu.Unlock()
}

// writeLegacy writes the single-password file of earlier builds (tests).
func (a *Auth) writeLegacy(pw string) error {
	var u User
	if err := hashPassword(&u, pw); err != nil {
		return err
	}
	b, _ := json.Marshal(u)
	if err := os.MkdirAll(filepath.Dir(a.legacy), 0o700); err != nil {
		return err
	}
	return os.WriteFile(a.legacy, b, 0o600)
}

// RecordLogin notes a successful sign-in, shown as Last sign-in.
func (a *Auth) RecordLogin(name string) {
	_ = a.update(func(f *usersFile) error {
		if u := find(f, normName(name)); u != nil {
			u.LastLogin = time.Now().UTC().Truncate(time.Second)
		}
		return nil
	})
}
