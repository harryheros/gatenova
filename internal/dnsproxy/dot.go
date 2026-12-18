package dnsproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// dot sends queries over one long-lived TLS connection (RFC 7858),
// several at a time: each gets its own ID on the connection and answers
// are matched by it, in whatever order the server sends them.
type dot struct {
	srv  Server
	tls  *tls.Config
	dial func(ctx context.Context, network, addr string) (net.Conn, error)

	mu      sync.Mutex
	cur     *dotConn
	dialing chan struct{} // closed when the dial in progress ends
	dialErr error         // how it ended
}

// A connection idle this long is replaced rather than reused: servers
// close idle connections after a while, and a route or NAT state may have
// gone with it.
const dotIdle = 20 * time.Second

var errConnClosed = errors.New("connection closed by the server")

// staleError: no answer on a connection made earlier, which may lead
// nowhere since the route changed. It says little about the server, so
// the query is tried again on a new connection if there is time.
type staleError struct{ err error }

func (e staleError) Error() string { return e.err.Error() }
func (e staleError) Unwrap() error { return e.err }

func newDoT(s Server, tc *tls.Config) *dot {
	d := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 15 * time.Second}
	return &dot{srv: s, tls: tc, dial: d.DialContext}
}

func (d *dot) addr() string {
	host := d.srv.Addr
	if host == "" {
		host = d.srv.Host
	}
	return net.JoinHostPort(host, strconv.Itoa(d.srv.Port))
}

func (d *dot) exchange(ctx context.Context, q []byte) ([]byte, error) {
	for try := 0; ; try++ {
		c, reused, err := d.conn(ctx)
		if err != nil {
			return nil, err
		}
		r, err := c.roundTrip(ctx, q)
		if err == nil {
			return r, nil
		}
		d.drop(c, err)
		if reused && try == 0 && ctx.Err() != nil {
			return nil, staleError{err} // the caller may try a new connection
		}
		// A reused connection the server had just closed, or one it closed
		// after answering another query on it, says nothing against the
		// server: try once more on a new one.
		if try > 0 || ctx.Err() != nil || !(reused || errors.Is(err, errConnClosed)) {
			return nil, err
		}
	}
}

// conn returns the current connection, dialing a new one if there is
// none or it has gone idle or dead. Queries that arrive while a dial is
// in progress wait for it instead of opening connections of their own.
func (d *dot) conn(ctx context.Context) (*dotConn, bool, error) {
	for {
		d.mu.Lock()
		c := d.cur
		if c != nil && (c.isDead() || c.idleFor() > dotIdle) {
			d.cur = nil
			c.close(errConnClosed)
			c = nil
		}
		if c != nil {
			d.mu.Unlock()
			return c, true, nil
		}
		wait := d.dialing
		if wait == nil {
			d.dialing = make(chan struct{})
			d.mu.Unlock()
			break
		}
		d.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
		d.mu.Lock()
		c, err := d.cur, d.dialErr
		d.mu.Unlock()
		if c == nil {
			if err != nil {
				return nil, false, err
			}
			continue
		}
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	c, err := d.dial1(dctx)
	cancel()
	d.mu.Lock()
	if err == nil {
		d.cur = c
	}
	d.dialErr = err
	close(d.dialing)
	d.dialing = nil
	d.mu.Unlock()
	return c, false, err
}

func (d *dot) dial1(ctx context.Context) (*dotConn, error) {
	raw, err := d.dial(ctx, "tcp", d.addr())
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, d.tls)
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	c := &dotConn{c: tc, pending: map[uint16]chan []byte{}, dead: make(chan struct{}), used: time.Now()}
	go c.read()
	return c, nil
}

func (d *dot) drop(c *dotConn, err error) {
	d.mu.Lock()
	if d.cur == c {
		d.cur = nil
	}
	d.mu.Unlock()
	c.close(err)
}

func (d *dot) reset() {
	d.mu.Lock()
	c := d.cur
	d.cur = nil
	d.mu.Unlock()
	if c != nil {
		c.close(errors.New("connections reset"))
	}
}

type dotConn struct {
	c   net.Conn
	wmu sync.Mutex

	mu      sync.Mutex
	pending map[uint16]chan []byte
	next    uint16
	used    time.Time
	err     error
	dead    chan struct{}
}

func (c *dotConn) isDead() bool {
	select {
	case <-c.dead:
		return true
	default:
		return false
	}
}

func (c *dotConn) idleFor() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.pending) > 0 {
		return 0
	}
	return time.Since(c.used)
}

func (c *dotConn) close(err error) {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	c.err = err
	close(c.dead)
	c.mu.Unlock()
	c.c.Close()
}

func (c *dotConn) roundTrip(ctx context.Context, q []byte) ([]byte, error) {
	if len(q) < headerLen || len(q) > 65535 {
		return nil, errMalformed
	}
	ch := make(chan []byte, 1)
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return nil, err
	}
	if len(c.pending) >= 1024 {
		c.mu.Unlock()
		return nil, errors.New("too many queries waiting on one connection")
	}
	id := c.next
	for c.pending[id] != nil {
		id++
	}
	c.next = id + 1
	c.pending[id] = ch
	c.used = time.Now()
	c.mu.Unlock()
	forget := func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}

	msg := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(msg, uint16(len(q)))
	copy(msg[2:], q)
	binary.BigEndian.PutUint16(msg[2:], id)
	c.wmu.Lock()
	dl, _ := ctx.Deadline()
	_ = c.c.SetWriteDeadline(dl)
	_, err := c.c.Write(msg)
	c.wmu.Unlock()
	if err != nil {
		forget()
		return nil, err
	}
	answer := func(r []byte) ([]byte, error) {
		r[0], r[1] = q[0], q[1]
		if !validAnswer(q, r) {
			return nil, errors.New("DNS response does not match query")
		}
		return r, nil
	}
	select {
	case r := <-ch:
		return answer(r)
	case <-c.dead:
		err = c.err
	case <-ctx.Done():
		err = ctx.Err()
	}
	// A server may answer and close straight away; the reader hands the
	// answer over before it marks the connection closed, but select picks
	// at random among cases that are ready. An answer that is there wins.
	select {
	case r := <-ch:
		return answer(r)
	default:
	}
	forget()
	return nil, err
}

func (c *dotConn) read() {
	br := bufio.NewReader(c.c)
	var lb [2]byte
	for {
		if _, err := io.ReadFull(br, lb[:]); err != nil {
			if errors.Is(err, io.EOF) {
				err = errConnClosed
			}
			c.close(err)
			return
		}
		n := int(binary.BigEndian.Uint16(lb[:]))
		if n < headerLen {
			c.close(fmt.Errorf("server sent a %d-byte message", n))
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			c.close(err)
			return
		}
		id := binary.BigEndian.Uint16(buf)
		c.mu.Lock()
		ch := c.pending[id]
		delete(c.pending, id)
		c.used = time.Now()
		c.mu.Unlock()
		if ch != nil {
			ch <- buf
		}
	}
}
