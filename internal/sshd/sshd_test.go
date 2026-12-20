package sshd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type fakeAuth struct {
	key      ssh.PublicKey
	signedIn chan string
}

func (f fakeAuth) SignedIn(user, ip string) {
	select {
	case f.signedIn <- user:
	default:
	}
}

func (f fakeAuth) Password(user, pw, ip string) (Login, error) {
	switch {
	case user == "alex" && pw == "pw":
		return Login{Name: "alex"}, nil
	case user == "tess" && pw == "pw":
		return Login{CodeRequired: true, Ticket: "t1"}, nil
	}
	return Login{}, errors.New("no")
}

func (f fakeAuth) Code(ticket, code, ip string) (string, error) {
	if ticket == "t1" && code == "123456" {
		return "tess", nil
	}
	return "", errors.New("no")
}

func (f fakeAuth) Key(user string, k ssh.PublicKey, ip string) (string, error) {
	if user == "alex" && bytes.Equal(k.Marshal(), f.key.Marshal()) && ip == "127.0.0.1" {
		return "alex", nil
	}
	return "", errors.New("no")
}

func signer(t *testing.T) ssh.Signer {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func serve(t *testing.T, keysOnly bool, user ssh.Signer) string {
	addr, _ := serveRecording(t, keysOnly, user)
	return addr
}

func serveRecording(t *testing.T, keysOnly bool, user ssh.Signer) (string, chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	rec := make(chan string, 8)
	s := &Server{Auth: fakeAuth{key: user.PublicKey(), signedIn: rec}, HostKeys: []ssh.Signer{signer(t)}, KeysOnly: keysOnly,
		Command: []string{"/bin/sh", "-c", `printf 'user=%s term=%s\n' "$GATENOVA_SSH_USER" "$TERM"; read x; echo "got=$x"; exit 3`}}
	go s.Serve(ln)
	return ln.Addr().String(), rec
}

func dial(addr, user string, auth ...ssh.AuthMethod) (*ssh.Client, error) {
	return ssh.Dial("tcp", addr, &ssh.ClientConfig{User: user, Auth: auth, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
}

func answers(pw, code string) ssh.AuthMethod {
	return ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
		out := make([]string, len(qs))
		for i, q := range qs {
			if strings.Contains(q, "Password") {
				out[i] = pw
			} else {
				out[i] = code
			}
		}
		return out, nil
	})
}

// shell opens the menu on a terminal and reports what it printed.
func shell(t *testing.T, c *ssh.Client) string {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	s.Stdout = &out
	in, _ := s.StdinPipe()
	if err := s.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	in.Write([]byte("hi\n"))
	err = s.Wait()
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 3 {
		t.Errorf("exit: %v", err)
	}
	return out.String()
}

func TestSSHSessions(t *testing.T) {
	key := signer(t)
	addr := serve(t, false, key)

	c, err := dial(addr, "alex", ssh.Password("pw"))
	if err != nil {
		t.Fatal(err)
	}
	if out := shell(t, c); !strings.Contains(out, "user=alex term=xterm-256color") || !strings.Contains(out, "got=hi") {
		t.Errorf("session output: %q", out)
	}
	// Commands, file transfer and forwarding are refused.
	s, _ := c.NewSession()
	if err := s.Run("id"); err == nil {
		t.Error("a command ran")
	}
	s, _ = c.NewSession()
	if err := s.RequestSubsystem("sftp"); err == nil {
		t.Error("sftp was started")
	}
	if _, err := c.Dial("tcp", "127.0.0.1:9"); err == nil {
		t.Error("port forwarding was allowed")
	}
	c.Close()

	if _, err := dial(addr, "alex", ssh.Password("wrong")); err == nil {
		t.Error("wrong password signed in")
	}
	// Two-step sign-in: the password, then the code.
	c, err = dial(addr, "tess", answers("pw", "123456"))
	if err != nil {
		t.Fatal("two-step: ", err)
	}
	if out := shell(t, c); !strings.Contains(out, "user=tess") {
		t.Errorf("two-step session: %q", out)
	}
	c.Close()
	if _, err := dial(addr, "tess", answers("pw", "000000")); err == nil {
		t.Error("a wrong code signed in")
	}
	if _, err := dial(addr, "tess", ssh.Password("pw")); err == nil {
		t.Error("the password alone signed in to a two-step account")
	}
	c, err = dial(addr, "alex", ssh.PublicKeys(key))
	if err != nil {
		t.Fatal("key: ", err)
	}
	c.Close()
	if _, err := dial(addr, "alex", ssh.PublicKeys(signer(t))); err == nil {
		t.Error("an unknown key signed in")
	}
}

func TestSSHKeysOnly(t *testing.T) {
	key := signer(t)
	addr := serve(t, true, key)
	if _, err := dial(addr, "alex", ssh.Password("pw"), answers("pw", "")); err == nil {
		t.Error("a password signed in with keys only")
	}
	c, err := dial(addr, "alex", ssh.PublicKeys(key))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestHostKeyKept(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadHostKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadHostKey(dir)
	if err != nil || !bytes.Equal(a.PublicKey().Marshal(), b.PublicKey().Marshal()) {
		t.Fatalf("the host key changed: %v", err)
	}
}

// A sign-in is recorded once the connection is signed in, not when a
// client only asks whether a public key would do (anyone can hold the
// public half).
func TestSignInRecordedAfterProof(t *testing.T) {
	key := signer(t)
	addr, rec := serveRecording(t, true, key)
	// A client with alex's public key but a different private key: the
	// server accepts the key query, then the signature fails.
	if _, err := dial(addr, "alex", ssh.PublicKeys(impostor{key.PublicKey(), signer(t)})); err == nil {
		t.Fatal("signed in without the private key")
	}
	select {
	case u := <-rec:
		t.Fatalf("recorded a sign-in for %s without proof", u)
	case <-time.After(200 * time.Millisecond):
	}
	c, err := dial(addr, "alex", ssh.PublicKeys(key))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case u := <-rec:
		if u != "alex" {
			t.Errorf("recorded %s", u)
		}
	case <-time.After(2 * time.Second):
		t.Error("the sign-in was not recorded")
	}
}

// impostor offers one public key and signs with another private key.
type impostor struct {
	pub ssh.PublicKey
	ssh.Signer
}

func (i impostor) PublicKey() ssh.PublicKey { return i.pub }

// SSH offers the post-quantum hybrid key exchange first, and a client
// that asks for it alone gets it (OpenSSH 10 does by default).
func TestSSHPostQuantumKeyExchange(t *testing.T) {
	if kex[0] != ssh.KeyExchangeMLKEM768X25519 {
		t.Errorf("first key exchange is %s, want %s", kex[0], ssh.KeyExchangeMLKEM768X25519)
	}
	key := signer(t)
	addr := serve(t, true, key)
	c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "alex", Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}}})
	if err != nil {
		t.Fatalf("a client that asks for %s only: %v", ssh.KeyExchangeMLKEM768X25519, err)
	}
	c.Close()
}
