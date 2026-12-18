package sshd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"

	"golang.org/x/crypto/ssh"
)

// SocketAuth asks the web interface's process over its private socket.
type SocketAuth struct{ c *http.Client }

// NewSocketAuth talks to the socket at path.
func NewSocketAuth(path string) *SocketAuth {
	return &SocketAuth{c: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		}}}}
}

func (a *SocketAuth) post(path string, in, out any) error {
	b, _ := json.Marshal(in)
	resp, err := a.c.Post("http://api"+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("sign-in refused (%d)", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (a *SocketAuth) Password(user, password, ip string) (Login, error) {
	var l Login
	err := a.post("/ssh/password", map[string]string{"user": user, "password": password, "ip": ip}, &l)
	return l, err
}

func (a *SocketAuth) Code(ticket, code, ip string) (string, error) {
	var l Login
	err := a.post("/ssh/code", map[string]string{"ticket": ticket, "code": code, "ip": ip}, &l)
	return l.Name, err
}

func (a *SocketAuth) Key(user string, key ssh.PublicKey, ip string) (string, error) {
	var l Login
	err := a.post("/ssh/key", map[string]string{"user": user, "key": string(ssh.MarshalAuthorizedKey(key)), "ip": ip}, &l)
	return l.Name, err
}

func (a *SocketAuth) SignedIn(user, ip string) {
	var out struct{}
	_ = a.post("/ssh/signed-in", map[string]string{"user": user, "ip": ip}, &out)
}
