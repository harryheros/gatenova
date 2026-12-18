package dnsproxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// --- certificates -------------------------------------------------------

type testPKI struct {
	pool *x509.CertPool
	cert tls.Certificate
}

var pkiOnce sync.Once
var pki testPKI

// testCerts makes a CA and a server certificate for dns.test and 127.0.0.1.
func testCerts(t *testing.T) testPKI {
	t.Helper()
	pkiOnce.Do(func() {
		caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "GateNova test CA"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
		caCert, _ := x509.ParseCertificate(caDER)
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "dns.test"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			DNSNames: []string{"dns.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		der, _ := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
		pki.pool = x509.NewCertPool()
		pki.pool.AddCert(caCert)
		pki.cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	})
	return pki
}

// --- messages -----------------------------------------------------------

func query(id uint16, name string, edns int) []byte {
	q := make([]byte, headerLen)
	binary.BigEndian.PutUint16(q, id)
	q[2] = 0x01
	binary.BigEndian.PutUint16(q[4:], 1)
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0, 0, 1, 0, 1) // A IN
	if edns > 0 {
		binary.BigEndian.PutUint16(q[10:], 1)
		q = append(q, 0, 0, 41, byte(edns>>8), byte(edns), 0, 0, 0, 0, 0, 0)
	}
	return q
}

// answer answers q with n A records for ip.
func answer(q []byte, ip net.IP, n int) []byte {
	end, _ := questionEnd(q)
	r := append([]byte{}, q[:end]...)
	r[2] |= 0x80
	r[3] = 0x80
	binary.BigEndian.PutUint16(r[6:], uint16(n))
	binary.BigEndian.PutUint16(r[10:], 0)
	for i := 0; i < n; i++ {
		r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		r = append(r, ip.To4()...)
	}
	return r
}

func firstA(t *testing.T, r []byte) string {
	t.Helper()
	end, err := questionEnd(r)
	if err != nil || binary.BigEndian.Uint16(r[6:]) == 0 || len(r) < end+16 {
		t.Fatalf("no answer record in %x", r)
	}
	return net.IP(r[end+12 : end+16]).String()
}

func rcode(r []byte) int { return int(r[3] & 0x0f) }

// --- fake servers -------------------------------------------------------

type dotServer struct {
	addr    string
	ip      net.IP
	conns   atomic.Int32
	queries atomic.Int32
	// pair: hold the first query of a connection until the second
	// arrives, then answer them in reverse order.
	pair bool
	// closeAfter: close the connection after this many answers.
	closeAfter int
	// silentAfter: after this many answers, read but never answer on that
	// connection (a route that leads nowhere any more).
	silentAfter int
	// dropFirst: the first connection is closed after reading one query,
	// without an answer.
	dropFirst bool
	records   int
	ln        net.Listener
}

func startDoT(t *testing.T, s *dotServer) *dotServer {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{testCerts(t).cert}})
	if err != nil {
		t.Fatal(err)
	}
	s.ln, s.addr = ln, ln.Addr().String()
	if s.ip == nil {
		s.ip = net.IPv4(192, 0, 2, 1)
	}
	if s.records == 0 {
		s.records = 1
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if n := s.conns.Add(1); n == 1 && s.dropFirst {
				go func() {
					defer c.Close()
					var b [512]byte
					_, _ = c.Read(b[:]) // handshake and the query, then nothing
				}()
				continue
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *dotServer) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	read := func() []byte {
		var lb [2]byte
		if _, err := io.ReadFull(br, lb[:]); err != nil {
			return nil
		}
		q := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(br, q); err != nil {
			return nil
		}
		s.queries.Add(1)
		return q
	}
	write := func(q []byte) {
		r := answer(q, s.ip, s.records)
		_, _ = c.Write(append([]byte{byte(len(r) >> 8), byte(len(r))}, r...))
	}
	for n := 1; ; n++ {
		q := read()
		if q == nil {
			return
		}
		if s.pair {
			q2 := read()
			if q2 == nil {
				return
			}
			write(q2)
		}
		if s.silentAfter > 0 && n > s.silentAfter {
			continue
		}
		write(q)
		if s.closeAfter > 0 && n >= s.closeAfter {
			return
		}
	}
}

type dohServer struct {
	url     string
	host    string
	port    int
	queries atomic.Int32
	h2      atomic.Int32
	ids     sync.Map
}

func startDoH(t *testing.T) *dohServer {
	t.Helper()
	s := &dohServer{}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad request", 400)
			return
		}
		q, _ := io.ReadAll(r.Body)
		s.queries.Add(1)
		if r.ProtoMajor == 2 {
			s.h2.Add(1)
		}
		s.ids.Store(binary.BigEndian.Uint16(q), true)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(answer(q, net.IPv4(192, 0, 2, 2), 1))
	}))
	ts.EnableHTTP2 = true
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{testCerts(t).cert}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	host, port, _ := net.SplitHostPort(ts.Listener.Addr().String())
	s.url, s.host = ts.URL, host
	s.port, _ = strconv.Atoi(port)
	return s
}

// plainServer is an unencrypted DNS server (the ISP's, for fallback).
func plainServer(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var n atomic.Int32
	go func() {
		buf := make([]byte, 4096)
		for {
			k, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			n.Add(1)
			_, _ = pc.WriteTo(answer(buf[:k], net.IPv4(192, 0, 2, 99), 1), addr)
		}
	}()
	return pc.LocalAddr().String(), &n
}

func dotServerCfg(s *dotServer) Server {
	host, port, _ := net.SplitHostPort(s.addr)
	p, _ := strconv.Atoi(port)
	return Server{Proto: "dot", Host: "dns.test", Addr: host, Port: p}
}

// deadServer is a port nothing listens on.
func deadServer(t *testing.T) Server {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	p, _ := strconv.Atoi(port)
	return Server{Proto: "dot", Host: "dns.test", Addr: "127.0.0.1", Port: p}
}

func startProxy(t *testing.T, cfg Config, opts ...func(*Proxy)) *Proxy {
	t.Helper()
	cfg.Listen = "127.0.0.1:0"
	cfg.RootCAs = testCerts(t).pool
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Listen(); err != nil {
		t.Fatal(err)
	}
	for _, o := range opts {
		o(p)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() { cancel(); <-done })
	go func() { p.Serve(ctx); close(done) }()
	return p
}

func askUDP(t *testing.T, addr string, q []byte) []byte {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := c.Write(q); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func askTCP(t *testing.T, addr string, q []byte) []byte {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	_, _ = c.Write(append([]byte{byte(len(q) >> 8), byte(len(q))}, q...))
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		t.Fatal(err)
	}
	r := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, r); err != nil {
		t.Fatal(err)
	}
	return r
}

// --- tests --------------------------------------------------------------

func TestDoTAnswers(t *testing.T) {
	s := startDoT(t, &dotServer{})
	p := startProxy(t, Config{Servers: []Server{dotServerCfg(s)}})
	r := askUDP(t, p.Addr(), query(0x1234, "check.test", 0))
	if binary.BigEndian.Uint16(r) != 0x1234 || rcode(r) != 0 || firstA(t, r) != "192.0.2.1" {
		t.Fatalf("answer %x", r)
	}
	st := p.Status()
	if st.Encrypted != 1 || st.Servers[0].State != "ok" || st.Servers[0].Answers == 0 {
		t.Fatalf("status %+v", st)
	}
}

func TestDoHAnswersOverHTTP2WithIDZero(t *testing.T) {
	s := startDoH(t)
	p := startProxy(t, Config{Servers: []Server{{Proto: "doh", Host: "dns.test", Addr: s.host, Port: s.port, Path: "/dns-query"}}})
	r := askUDP(t, p.Addr(), query(0xbeef, "check.test", 1232))
	if binary.BigEndian.Uint16(r) != 0xbeef || firstA(t, r) != "192.0.2.2" {
		t.Fatalf("answer %x", r)
	}
	if s.h2.Load() == 0 {
		t.Fatal("expected HTTP/2")
	}
	if _, ok := s.ids.Load(uint16(0xbeef)); ok {
		t.Fatal("the asker's ID was sent to the server; RFC 8484 asks for 0")
	}
}

func TestDoTMatchesAnswersByID(t *testing.T) {
	s := startDoT(t, &dotServer{pair: true})
	p := startProxy(t, Config{Servers: []Server{dotServerCfg(s)}}, func(p *Proxy) { p.noProbes = true })
	var wg sync.WaitGroup
	got := make([]uint16, 2)
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := askUDP(t, p.Addr(), query(uint16(100+i), "n"+strconv.Itoa(i)+".test", 0))
			if !sameQuestion(query(0, "n"+strconv.Itoa(i)+".test", 0), r) {
				t.Errorf("query %d got the other's answer", i)
			}
			got[i] = binary.BigEndian.Uint16(r)
		}()
		time.Sleep(50 * time.Millisecond) // the server holds the first until the second arrives
	}
	wg.Wait()
	if got[0] != 100 || got[1] != 101 {
		t.Fatalf("ids %v", got)
	}
	if n := s.conns.Load(); n != 1 {
		t.Fatalf("%d connections, want both queries on one", n)
	}
}

func TestQueriesAtOnceShareOneNewConnection(t *testing.T) {
	s := startDoT(t, &dotServer{})
	p := startProxy(t, Config{Servers: []Server{dotServerCfg(s)}}, func(p *Proxy) { p.noProbes = true })
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := askUDP(t, p.Addr(), query(uint16(i), "check.test", 0)); rcode(r) != 0 {
				t.Errorf("rcode %d", rcode(r))
			}
		}()
	}
	wg.Wait()
	if n := s.conns.Load(); n != 1 {
		t.Fatalf("%d connections for 20 queries at once, want 1", n)
	}
}

func TestSecondServerWhenTheFirstFails(t *testing.T) {
	s := startDoT(t, &dotServer{})
	p := startProxy(t, Config{Servers: []Server{deadServer(t), dotServerCfg(s)}})
	r := askUDP(t, p.Addr(), query(7, "check.test", 0))
	if firstA(t, r) != "192.0.2.1" {
		t.Fatalf("answer %x", r)
	}
	st := p.Status()
	if st.Servers[0].State != "failing" || !strings.Contains(st.Servers[0].LastError, "refused") || st.Servers[1].State != "ok" {
		t.Fatalf("status %+v", st.Servers)
	}
}

func TestNothingSentInTheClearWithoutFallback(t *testing.T) {
	plain, n := plainServer(t)
	_ = plain // configured nowhere: it must not be asked
	p := startProxy(t, Config{Servers: []Server{deadServer(t)}})
	r := askUDP(t, p.Addr(), query(9, "check.test", 0))
	if rcode(r) != rcodeServFail || binary.BigEndian.Uint16(r) != 9 || !sameQuestion(query(9, "check.test", 0), r) {
		t.Fatalf("want SERVFAIL, got %x", r)
	}
	if n.Load() != 0 {
		t.Fatal("a plain server was asked")
	}
	if st := p.Status(); st.Failed != 1 || st.Clear != 0 || st.FallbackAllowed {
		t.Fatalf("status %+v", st)
	}
}

func TestFallbackInTheClearWhenAllowed(t *testing.T) {
	plain, n := plainServer(t)
	p := startProxy(t, Config{Servers: []Server{deadServer(t)}, Fallback: []string{plain}})
	r := askUDP(t, p.Addr(), query(9, "check.test", 0))
	if firstA(t, r) != "192.0.2.99" || n.Load() != 1 {
		t.Fatalf("answer %x, plain queries %d", r, n.Load())
	}
	if st := p.Status(); st.Clear != 1 || st.LastClear.IsZero() || !st.FallbackAllowed {
		t.Fatalf("status %+v", st)
	}
}

func TestLargeAnswerTruncatedForUDPWholeOverTCP(t *testing.T) {
	s := startDoT(t, &dotServer{records: 60}) // 60 × 16 bytes > 512
	p := startProxy(t, Config{Servers: []Server{dotServerCfg(s)}})
	r := askUDP(t, p.Addr(), query(3, "big.test", 0))
	if r[2]&0x02 == 0 || len(r) > 512 {
		t.Fatalf("want TC over UDP, got %d bytes flags %x", len(r), r[2])
	}
	r = askUDP(t, p.Addr(), query(4, "big.test", 4096))
	if r[2]&0x02 != 0 || binary.BigEndian.Uint16(r[6:]) != 60 {
		t.Fatal("an asker that takes 4096 bytes gets the whole answer")
	}
	r = askTCP(t, p.Addr(), query(5, "big.test", 0))
	if r[2]&0x02 != 0 || binary.BigEndian.Uint16(r[6:]) != 60 || binary.BigEndian.Uint16(r) != 5 {
		t.Fatalf("TCP answer %d records", binary.BigEndian.Uint16(r[6:]))
	}
}

func TestCertificateMustNameTheServer(t *testing.T) {
	s := startDoT(t, &dotServer{})
	srv := dotServerCfg(s)
	srv.Host = "other.test"
	p := startProxy(t, Config{Servers: []Server{srv}})
	r := askUDP(t, p.Addr(), query(1, "check.test", 0))
	if rcode(r) != rcodeServFail || s.queries.Load() != 0 {
		t.Fatal("a server whose certificate names someone else must not be asked")
	}
	if e := p.Status().Servers[0].LastError; !strings.Contains(e, "certificate") {
		t.Fatalf("error %q", e)
	}
}

// Servers may answer and close the connection straight away (some do it
// on every query). The answer counts; the close is no failure.
func TestAnswerThenCloseIsAnAnswer(t *testing.T) {
	s := startDoT(t, &dotServer{closeAfter: 1})
	p := startProxy(t, Config{Servers: []Server{dotServerCfg(s)}}, func(p *Proxy) { p.noProbes = true })
	for i := range 150 {
		if r := askUDP(t, p.Addr(), query(uint16(i), "check.test", 0)); rcode(r) != 0 {
			t.Fatalf("query %d: rcode %d (%s)", i, rcode(r), p.Status().Servers[0].LastError)
		}
	}
	if st := p.Status().Servers[0]; st.Errors != 0 {
		t.Fatalf("%d errors counted: %s", st.Errors, st.LastError)
	}
	// One connection per query: an answer that arrived with the close was
	// used, not thrown away and asked for again.
	if n := s.conns.Load(); n != 150 {
		t.Fatalf("%d connections for 150 queries", n)
	}
}

// A connection the server closes without answering our query (it had
// answered another query on it, or dropped it) gets one more try on a new
// connection, even if it was new itself.
func TestClosedBeforeAnsweringTriesANewConnection(t *testing.T) {
	s := startDoT(t, &dotServer{dropFirst: true})
	p := startProxy(t, Config{Servers: []Server{dotServerCfg(s)}}, func(p *Proxy) { p.noProbes = true })
	if r := askUDP(t, p.Addr(), query(1, "check.test", 0)); rcode(r) != 0 {
		t.Fatalf("rcode %d (%s)", rcode(r), p.Status().Servers[0].LastError)
	}
	if n := s.conns.Load(); n != 2 {
		t.Fatalf("%d connections, want the dropped one and a new one", n)
	}
	if st := p.Status().Servers[0]; st.Errors != 0 {
		t.Fatalf("%d errors counted: %s", st.Errors, st.LastError)
	}
}

// The startup probe and the first queries share connections with a server
// that answers one query per connection; nothing may fail.
func TestProbeAndQueriesOnAServerThatClosesEachTime(t *testing.T) {
	s := startDoT(t, &dotServer{closeAfter: 1})
	p := startProxy(t, Config{Servers: []Server{dotServerCfg(s)}})
	for i := range 20 {
		if r := askUDP(t, p.Addr(), query(uint16(i), "check.test", 0)); rcode(r) != 0 {
			t.Fatalf("query %d: rcode %d (%s)", i, rcode(r), p.Status().Servers[0].LastError)
		}
	}
}

// After a route change the old connection swallows questions; the same
// query goes out again on a new connection instead of failing.
func TestSilentOldConnectionRetriedOnNewOne(t *testing.T) {
	s := startDoT(t, &dotServer{silentAfter: 1})
	p := startProxy(t, Config{Servers: []Server{dotServerCfg(s)}}, func(p *Proxy) {
		p.noProbes = true
		p.attempt, p.total = 300*time.Millisecond, 2*time.Second
	})
	for i := range 3 {
		if r := askUDP(t, p.Addr(), query(uint16(i), "check.test", 0)); rcode(r) != 0 {
			t.Fatalf("query %d: rcode %d", i, rcode(r))
		}
	}
	if st := p.Status().Servers[0]; st.Errors != 0 || st.State != "ok" {
		t.Fatalf("%+v", st)
	}
	if n := s.conns.Load(); n != 3 {
		t.Fatalf("%d connections, want a new one for each silent old one", n)
	}
}

func TestRestingServerDoesNotDelayAnswers(t *testing.T) {
	// A server that accepts connections and never answers: each try waits
	// for the whole attempt time.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	pn, _ := strconv.Atoi(port)
	plain, _ := plainServer(t)
	p := startProxy(t, Config{Servers: []Server{{Proto: "dot", Host: "dns.test", Addr: "127.0.0.1", Port: pn}}, Fallback: []string{plain}},
		func(p *Proxy) { p.attempt = time.Second })
	for i := range 2 {
		askUDP(t, p.Addr(), query(uint16(i), "check.test", 0))
	}
	start := time.Now()
	r := askUDP(t, p.Addr(), query(9, "check.test", 0))
	if took := time.Since(start); took > 500*time.Millisecond || firstA(t, r) != "192.0.2.99" {
		t.Fatalf("third query took %v; a server that failed twice should rest", took)
	}
}

func TestResetStartsNewConnections(t *testing.T) {
	s := startDoT(t, &dotServer{})
	p := startProxy(t, Config{Servers: []Server{dotServerCfg(s)}}, func(p *Proxy) { p.noProbes = true })
	askUDP(t, p.Addr(), query(1, "check.test", 0))
	before := s.conns.Load()
	p.Reset()
	askUDP(t, p.Addr(), query(2, "check.test", 0))
	if s.conns.Load() <= before {
		t.Fatal("after a reset the next query must use a new connection")
	}
	if st := p.Status().Servers[0]; st.Errors != 0 {
		t.Fatalf("reset counted as an error: %s", st.LastError)
	}
}

func TestProbesShowStateBeforeAnyQuery(t *testing.T) {
	s := startDoT(t, &dotServer{})
	dir := t.TempDir()
	p := startProxy(t, Config{Servers: []Server{dotServerCfg(s), deadServer(t)}, Status: filepath.Join(dir, "status.json")})
	_ = p
	var st Status
	for i := 0; i < 50; i++ {
		time.Sleep(100 * time.Millisecond)
		b, err := os.ReadFile(filepath.Join(dir, "status.json"))
		if err == nil && json.Unmarshal(b, &st) == nil && len(st.Servers) == 2 && st.Servers[0].State == "ok" && st.Servers[1].State == "failing" {
			break
		}
	}
	if len(st.Servers) != 2 || st.Servers[0].State != "ok" || st.Servers[1].State != "failing" {
		t.Fatalf("status file %+v", st)
	}
	if st.Encrypted != 0 {
		t.Fatal("probes are not answers to the LANs")
	}
}

func TestRejectsMalformedConfig(t *testing.T) {
	for _, c := range []Config{
		{},
		{Servers: []Server{{Proto: "dot", Port: 853}}},
		{Servers: []Server{{Proto: "doh", Host: "a.test", Port: 443}}},
		{Servers: []Server{{Proto: "doq", Host: "a.test", Port: 853}}},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}
