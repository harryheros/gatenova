package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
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
