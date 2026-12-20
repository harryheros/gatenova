package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"
)

func makeTestCert(t *testing.T, cn string, sans []string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     sans,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &pk.PublicKey, pk)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

func TestTLSCertStoreLifecycle(t *testing.T) {
	dir := t.TempDir()
	cs := newCertStore(dir)
	if err := cs.loadInitial(); err != nil {
		t.Fatal(err)
	}
	info := cs.info()
	if info.Custom || info.Subject == "" || info.Fingerprint == "" || info.Expired {
		t.Fatalf("unexpected initial self-signed info: %+v", info)
	}

	// Reject expired cert.
	expCert, expKey := makeTestCert(t, "old.corp.test", []string{"old.corp.test"},
		time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	if _, err := cs.install(expCert, expKey); err == nil {
		t.Fatal("expected expired certificate to be rejected")
	}

	// Reject mismatched key.
	goodCert, goodKey := makeTestCert(t, "fw.corp.test", []string{"fw.corp.test", "*.gw.corp.test"},
		time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	if _, err := cs.install(goodCert, expKey); err == nil {
		t.Fatal("expected mismatched key to be rejected")
	}

	// Install valid custom cert and verify hot-reload + SAN host matching.
	info, err := cs.install(goodCert, goodKey)
	if err != nil {
		t.Fatalf("install valid cert: %v", err)
	}
	if !info.Custom || info.Subject != "fw.corp.test" || info.Expired || info.ExpiringSoon {
		t.Fatalf("unexpected custom cert info: %+v", info)
	}
	if !cs.hostMatchesCustomSAN("fw.corp.test") || !cs.hostMatchesCustomSAN("east.gw.corp.test") {
		t.Error("expected SAN host match for exact and single-label wildcard")
	}
	if cs.hostMatchesCustomSAN("a.b.gw.corp.test") || cs.hostMatchesCustomSAN("evil.test") {
		t.Error("unexpected SAN match for multi-label or unrelated host")
	}

	// Fresh certStore loading from disk should restore the custom cert.
	cs2 := newCertStore(dir)
	if err := cs2.loadInitial(); err != nil {
		t.Fatal(err)
	}
	if !cs2.info().Custom || cs2.info().Subject != "fw.corp.test" {
		t.Fatalf("custom cert did not persist: %+v", cs2.info())
	}

	// Reset restores self-signed and removes custom SAN match.
	info, err = cs2.reset()
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	if info.Custom {
		t.Fatalf("expected self-signed after reset: %+v", info)
	}
	if cs2.hostMatchesCustomSAN("fw.corp.test") {
		t.Error("custom SAN should not match after reset")
	}
}

func TestSelfSignedCertSyncsWithLANAddresses(t *testing.T) {
	dir := t.TempDir()
	cs := newCertStore(dir)
	if err := cs.loadInitial(); err != nil {
		t.Fatal(err)
	}
	origFP := cs.info().Fingerprint

	// Moving LAN to 10.0.0.1 with hostname "gw" regenerates the self-signed cert.
	if err := cs.syncSelfSigned("gw", []string{"gw", "gw.home.arpa", "localhost"}, []net.IP{net.ParseIP("10.0.0.1"), net.ParseIP("127.0.0.1")}); err != nil {
		t.Fatalf("syncSelfSigned: %v", err)
	}
	info := cs.info()
	if info.Fingerprint == origFP {
		t.Fatal("expected self-signed cert to regenerate when LAN IP changed")
	}
	for _, want := range []string{"gw", "gw.home.arpa", "10.0.0.1"} {
		if !slices.Contains(info.SANs, want) {
			t.Errorf("SANs %v missing %q", info.SANs, want)
		}
	}

	// Repeating sync with the same SANs keeps the certificate stable.
	fp2 := info.Fingerprint
	if err := cs.syncSelfSigned("gw", []string{"gw", "gw.home.arpa", "localhost"}, []net.IP{net.ParseIP("10.0.0.1"), net.ParseIP("127.0.0.1")}); err != nil {
		t.Fatalf("second syncSelfSigned: %v", err)
	}
	if cs.info().Fingerprint != fp2 {
		t.Fatal("self-signed cert regenerated unnecessarily when SANs already matched")
	}

	// Custom certificate is never overwritten by syncSelfSigned.
	customCert, customKey := makeTestCert(t, "custom.example.com", []string{"custom.example.com"},
		time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	if _, err := cs.install(customCert, customKey); err != nil {
		t.Fatal(err)
	}
	if err := cs.syncSelfSigned("gw2", []string{"gw2", "localhost"}, []net.IP{net.ParseIP("10.10.0.1")}); err != nil {
		t.Fatal(err)
	}
	if !cs.info().Custom || cs.info().Subject != "custom.example.com" {
		t.Fatalf("syncSelfSigned overwrote custom cert: %+v", cs.info())
	}

	// Resetting back to self-signed picks up the latest synced LAN SANs.
	resetInfo, err := cs.reset()
	if err != nil {
		t.Fatal(err)
	}
	if resetInfo.Custom || !slices.Contains(resetInfo.SANs, "10.10.0.1") {
		t.Fatalf("reset did not apply current LAN SANs: %+v", resetInfo)
	}
}

// A certificate made by 1.2.0 for the default LAN is kept on update: it
// already names everything asked for, so browsers do not ask again.
func TestSelfSignedFrom120IsKept(t *testing.T) {
	dir := t.TempDir()
	old, err := createSelfSigned(dir, "gatenova", []string{"gatenova", "gatenova.lan", "gatenova.lan", "localhost"}, []net.IP{net.ParseIP("192.168.1.1")})
	if err != nil {
		t.Fatal(err)
	}
	oldLeaf, err := leafOf(&old)
	if err != nil {
		t.Fatal(err)
	}
	cs := newCertStore(dir)
	cs.set(&old, oldLeaf, false)
	if err := cs.syncSelfSigned("gatenova", []string{"gatenova", "gatenova.lan", "localhost"}, []net.IP{net.ParseIP("192.168.1.1")}); err != nil {
		t.Fatal(err)
	}
	cs.mu.RLock()
	same := cs.leaf.SerialNumber.Cmp(oldLeaf.SerialNumber) == 0
	cs.mu.RUnlock()
	if !same {
		t.Error("an unchanged router got a new certificate")
	}
}

// The web interface agrees on keys with ML-KEM-768 and X25519 together
// when the browser can, as current browsers do, and still with X25519
// alone when it cannot.
func TestAdminTLSIsPostQuantum(t *testing.T) {
	cert, err := createSelfSigned(t.TempDir(), "gw", []string{"gw", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", adminTLS(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	for _, tc := range []struct {
		curves []tls.CurveID
		want   tls.CurveID
	}{
		{nil, tls.X25519MLKEM768}, // a client with today's defaults
		{[]tls.CurveID{tls.X25519MLKEM768}, tls.X25519MLKEM768},
		{[]tls.CurveID{tls.X25519}, tls.X25519}, // an older client still connects
	} {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, CurvePreferences: tc.curves})
		if err != nil {
			t.Fatalf("client %v: %v", tc.curves, err)
		}
		if got := c.ConnectionState().CurveID; got != tc.want {
			t.Errorf("client %v agreed on %v, want %v", tc.curves, got, tc.want)
		}
		c.Close()
	}
}
