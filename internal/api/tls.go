package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const maxPEMSize = 256 << 10

// CertInfo describes the active HTTPS certificate without exposing private keys.
type CertInfo struct {
	Custom       bool      `json:"custom"`
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	SANs         []string  `json:"sans"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	Fingerprint  string    `json:"fingerprint"`
	Expired      bool      `json:"expired"`
	ExpiringSoon bool      `json:"expiring_soon"`
}

type certStore struct {
	dir     string
	mu      sync.RWMutex
	cert    *tls.Certificate
	leaf    *x509.Certificate
	custom  bool
	dnsSANs []string
}

func newCertStore(dir string) *certStore {
	return &certStore{dir: dir}
}

func (cs *certStore) loadInitial() error {
	if cs.dir == "" {
		return nil
	}
	ccrt, ckey := filepath.Join(cs.dir, "custom.crt"), filepath.Join(cs.dir, "custom.key")
	if c, err := tls.LoadX509KeyPair(ccrt, ckey); err == nil {
		if leaf, err := leafOf(&c); err == nil {
			cs.set(&c, leaf, true)
			return nil
		}
	}
	c, err := loadOrCreateSelfSigned(cs.dir)
	if err != nil {
		return err
	}
	leaf, err := leafOf(&c)
	if err != nil {
		return err
	}
	cs.set(&c, leaf, false)
	return nil
}

func (cs *certStore) set(c *tls.Certificate, leaf *x509.Certificate, custom bool) {
	var dnsSANs []string
	if custom && leaf != nil {
		for _, d := range leaf.DNSNames {
			d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			if d != "" {
				dnsSANs = append(dnsSANs, d)
			}
		}
	}
	cs.mu.Lock()
	cs.cert = c
	cs.leaf = leaf
	cs.custom = custom
	cs.dnsSANs = dnsSANs
	cs.mu.Unlock()
}

func (cs *certStore) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cs.mu.RLock()
	c := cs.cert
	cs.mu.RUnlock()
	if c == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	return c, nil
}

// hostMatchesCustomSAN reports whether host matches a DNS SAN in an installed
// custom certificate (supporting exact matches and single-label *.domain wildcards).
func (cs *certStore) hostMatchesCustomSAN(host string) bool {
	cs.mu.RLock()
	sans := cs.dnsSANs
	cs.mu.RUnlock()
	for _, pat := range sans {
		if pat == host {
			return true
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) {
				label := strings.TrimSuffix(host, suffix)
				if label != "" && !strings.Contains(label, ".") {
					return true
				}
			}
		}
	}
	return false
}

func (cs *certStore) info() CertInfo {
	cs.mu.RLock()
	leaf, custom := cs.leaf, cs.custom
	cs.mu.RUnlock()
	if leaf == nil {
		return CertInfo{}
	}
	var sans []string
	sans = append(sans, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
	}
	if sans == nil {
		sans = []string{}
	}
	sum := sha256.Sum256(leaf.Raw)
	fp := strings.ToUpper(hex.EncodeToString(sum[:]))
	var pairs []string
	for i := 0; i < len(fp); i += 2 {
		pairs = append(pairs, fp[i:i+2])
	}
	now := time.Now()
	subj := leaf.Subject.CommonName
	if subj == "" {
		subj = leaf.Subject.String()
	}
	iss := leaf.Issuer.CommonName
	if iss == "" {
		iss = leaf.Issuer.String()
	}
	return CertInfo{
		Custom:       custom,
		Subject:      subj,
		Issuer:       iss,
		SANs:         sans,
		NotBefore:    leaf.NotBefore.UTC(),
		NotAfter:     leaf.NotAfter.UTC(),
		Fingerprint:  strings.Join(pairs, ":"),
		Expired:      now.After(leaf.NotAfter),
		ExpiringSoon: !now.After(leaf.NotAfter) && leaf.NotAfter.Before(now.Add(30*24*time.Hour)),
	}
}

// install validates and hot-reloads a custom PEM certificate chain and private key.
func (cs *certStore) install(certPEM, keyPEM []byte) (CertInfo, error) {
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return CertInfo{}, errors.New("Both certificate and private key are required.")
	}
	if len(certPEM) > maxPEMSize || len(keyPEM) > maxPEMSize {
		return CertInfo{}, errors.New("Certificate or key is too large.")
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return CertInfo{}, fmt.Errorf("Certificate and private key do not match or are not valid PEM: %v", err)
	}
	leaf, err := leafOf(&c)
	if err != nil {
		return CertInfo{}, fmt.Errorf("Invalid X.509 certificate: %v", err)
	}
	now := time.Now()
	if now.After(leaf.NotAfter) {
		return CertInfo{}, errors.New("This certificate has already expired.")
	}
	if now.Add(24 * time.Hour).Before(leaf.NotBefore) {
		return CertInfo{}, errors.New("This certificate is not valid yet.")
	}
	if leaf.IsCA && len(c.Certificate) > 1 {
		return CertInfo{}, errors.New("The first certificate in the chain must be the server certificate, not a CA.")
	}
	if cs.dir != "" {
		if err := os.MkdirAll(cs.dir, 0o700); err != nil {
			return CertInfo{}, err
		}
		if err := writeFileSync(filepath.Join(cs.dir, "custom.key"), keyPEM, 0o600); err != nil {
			return CertInfo{}, err
		}
		if err := writeFileSync(filepath.Join(cs.dir, "custom.crt"), certPEM, 0o644); err != nil {
			return CertInfo{}, err
		}
	}
	cs.set(&c, leaf, true)
	return cs.info(), nil
}

// reset removes any custom certificate and switches back to the self-signed certificate.
func (cs *certStore) reset() (CertInfo, error) {
	if cs.dir != "" {
		_ = os.Remove(filepath.Join(cs.dir, "custom.crt"))
		_ = os.Remove(filepath.Join(cs.dir, "custom.key"))
		c, err := loadOrCreateSelfSigned(cs.dir)
		if err != nil {
			return CertInfo{}, err
		}
		leaf, err := leafOf(&c)
		if err != nil {
			return CertInfo{}, err
		}
		cs.set(&c, leaf, false)
	}
	return cs.info(), nil
}

func leafOf(c *tls.Certificate) (*x509.Certificate, error) {
	if c.Leaf != nil {
		return c.Leaf, nil
	}
	if len(c.Certificate) == 0 {
		return nil, errors.New("empty certificate")
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return nil, err
	}
	c.Leaf = leaf
	return leaf, nil
}

// loadOrCreateSelfSigned keeps a self-signed certificate for the router. It is
// valid for ten years; browsers show a warning once, as with any router.
func loadOrCreateSelfSigned(dir string) (tls.Certificate, error) {
	crt, key := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if c, err := tls.LoadX509KeyPair(crt, key); err == nil {
		return c, nil
	}
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	host, _ := os.Hostname()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "GateNova " + host, Organization: []string{"GateNova"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host, host + ".lan", "gatenova.lan", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("192.168.1.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &pk.PublicKey, pk)
	if err != nil {
		return tls.Certificate{}, err
	}
	kb, _ := x509.MarshalECPrivateKey(pk)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, err
	}
	if err := writeFileSync(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := writeFileSync(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	return tls.LoadX509KeyPair(crt, key)
}
