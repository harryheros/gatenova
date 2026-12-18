package dnsproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// doh sends queries as RFC 8484 POST requests over HTTP/2 (HTTP/1.1 if
// the server offers nothing else), many at once on one connection.
type doh struct {
	srv Server
	url string
	tls *tls.Config

	mu     sync.Mutex
	client *http.Client
}

func newDoH(s Server, tc *tls.Config) *doh {
	host := s.Host
	if net.ParseIP(host) != nil && !isIPv4(host) {
		host = "[" + host + "]"
	}
	if s.Port != 443 {
		host += ":" + strconv.Itoa(s.Port)
	}
	h := &doh{srv: s, url: "https://" + host + s.Path, tls: tc}
	h.client = h.newClient()
	return h
}

func isIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil
}

func (h *doh) newClient() *http.Client {
	d := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 15 * time.Second}
	dial := d.DialContext
	if h.srv.Addr != "" {
		// Connect to the configured address; the certificate is still
		// checked against the host name.
		target := net.JoinHostPort(h.srv.Addr, strconv.Itoa(h.srv.Port))
		dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, target)
		}
	}
	t := &http.Transport{
		Proxy:               nil, // never through a proxy from the environment
		DialContext:         dial,
		TLSClientConfig:     h.tls.Clone(),
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 3 * time.Second,
	}
	return &http.Client{Transport: t}
}

func (h *doh) exchange(ctx context.Context, q []byte) ([]byte, error) {
	if len(q) < headerLen || len(q) > 65535 {
		return nil, errMalformed
	}
	// ID 0 makes identical questions cacheable on the way (RFC 8484 4.1).
	body := bytes.Clone(q)
	body[0], body[1] = 0, 0
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	h.mu.Lock()
	c := h.client
	h.mu.Unlock()
	reused := false
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}))
	resp, err := c.Do(req)
	if err != nil && reused {
		// A connection from before (reset, or silent since the route
		// changed): the caller tries again on a new one.
		h.reset()
		return nil, staleError{err}
	}
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // drop the "Post <url>:" prefix
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("server returned HTTP %d", resp.StatusCode)
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "application/dns-message" {
		return nil, fmt.Errorf("unexpected Content-Type %q (expected application/dns-message)", mt)
	}
	r, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	if len(r) < headerLen || len(r) > 65535 {
		return nil, errMalformed
	}
	r[0], r[1] = q[0], q[1]
	if !validAnswer(q, r) {
		return nil, errors.New("DNS response does not match query")
	}
	return r, nil
}

// reset drops every connection: the next query starts a new one, on
// whatever route the router uses by then.
func (h *doh) reset() {
	h.mu.Lock()
	old := h.client
	h.client = h.newClient()
	h.mu.Unlock()
	old.CloseIdleConnections()
}
