package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	acmeLetsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	acmeLetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// ACMEConfig stores automatic DNS-01 certificate settings in DataDir/acme.json.
type ACMEConfig struct {
	Enabled      bool       `json:"enabled"`
	Domain       string     `json:"domain"`
	Email        string     `json:"email"`
	CA           string     `json:"ca"` // letsencrypt | staging | custom
	DirectoryURL string     `json:"directory_url,omitempty"`
	Provider     string     `json:"provider"` // cloudflare | webhook
	Token        string     `json:"token,omitempty"`
	WebhookURL   string     `json:"webhook_url,omitempty"`
	AccountKey   string     `json:"account_key,omitempty"` // PEM ECDSA P-256 key
	LastRun      *time.Time `json:"last_run,omitempty"`
	LastOK       *time.Time `json:"last_ok,omitempty"`
	LastError    string     `json:"last_error,omitempty"`
}

// ACMEView is the redacted view returned to the web UI (never exposes secrets).
type ACMEView struct {
	Enabled      bool       `json:"enabled"`
	Domain       string     `json:"domain"`
	Email        string     `json:"email"`
	CA           string     `json:"ca"`
	DirectoryURL string     `json:"directory_url,omitempty"`
	Provider     string     `json:"provider"`
	HasToken     bool       `json:"has_token"`
	WebhookURL   string     `json:"webhook_url,omitempty"`
	LastRun      *time.Time `json:"last_run,omitempty"`
	LastOK       *time.Time `json:"last_ok,omitempty"`
	LastError    string     `json:"last_error,omitempty"`
}

type acmeManager struct {
	path   string
	certs  *certStore
	client *http.Client
	// propagationWait controls how long to wait after setting a DNS-01 TXT record.
	propagationWait time.Duration
	cfBase          string

	mu      sync.Mutex
	cfg     ACMEConfig
	renewMu sync.Mutex
}

func newACMEManager(dir string, certs *certStore) *acmeManager {
	m := &acmeManager{
		certs:           certs,
		client:          &http.Client{Timeout: 30 * time.Second},
		propagationWait: 15 * time.Second,
		cfBase:          "https://api.cloudflare.com/client/v4",
		cfg:             ACMEConfig{CA: "letsencrypt", Provider: "cloudflare"},
	}
	if dir != "" {
		m.path = filepath.Join(dir, "acme.json")
		m.load()
	}
	return m
}

func (m *acmeManager) load() {
	b, err := os.ReadFile(m.path)
	if err != nil {
		return
	}
	var c ACMEConfig
	if json.Unmarshal(b, &c) == nil {
		if c.CA == "" {
			c.CA = "letsencrypt"
		}
		if c.Provider == "" {
			c.Provider = "cloudflare"
		}
		m.cfg = c
	}
}

func (m *acmeManager) saveLocked() error {
	if m.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m.cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeFileSync(m.path, append(b, '\n'), 0o600)
}

func (m *acmeManager) view() ACMEView {
	m.mu.Lock()
	c := m.cfg
	m.mu.Unlock()
	return ACMEView{
		Enabled:      c.Enabled,
		Domain:       c.Domain,
		Email:        c.Email,
		CA:           c.CA,
		DirectoryURL: c.DirectoryURL,
		Provider:     c.Provider,
		HasToken:     c.Token != "",
		WebhookURL:   c.WebhookURL,
		LastRun:      c.LastRun,
		LastOK:       c.LastOK,
		LastError:    c.LastError,
	}
}

func (m *acmeManager) update(in ACMEConfig) (ACMEView, error) {
	in.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Domain), "."))
	in.Email = strings.TrimSpace(in.Email)
	in.DirectoryURL = strings.TrimSpace(in.DirectoryURL)
	in.WebhookURL = strings.TrimSpace(in.WebhookURL)
	in.Token = strings.TrimSpace(in.Token)
	if in.CA == "" {
		in.CA = "letsencrypt"
	}
	if in.Provider == "" {
		in.Provider = "cloudflare"
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if in.Token == "" {
		in.Token = m.cfg.Token
	}
	if in.Enabled {
		if in.Domain == "" || !strings.Contains(in.Domain, ".") || strings.ContainsAny(in.Domain, " \t\r\n/*") {
			return ACMEView{}, errors.New("Enter a valid domain name such as fw.example.com.")
		}
		if in.Email != "" && (!strings.Contains(in.Email, "@") || strings.ContainsAny(in.Email, " \t\r\n")) {
			return ACMEView{}, errors.New("Enter a valid contact email address.")
		}
		switch in.CA {
		case "letsencrypt", "staging":
		case "custom":
			if u, err := url.Parse(in.DirectoryURL); err != nil || u.Scheme != "https" || u.Host == "" {
				return ACMEView{}, errors.New("Custom ACME directory must be an https:// URL.")
			}
		default:
			return ACMEView{}, errors.New("Choose Let's Encrypt, Staging, or a custom ACME directory.")
		}
		switch in.Provider {
		case "cloudflare":
			if in.Token == "" {
				return ACMEView{}, errors.New("Enter a Cloudflare API token with Zone:Read and DNS:Edit permissions.")
			}
		case "webhook":
			if u, err := url.Parse(in.WebhookURL); err != nil || u.Scheme != "https" || u.Host == "" {
				return ACMEView{}, errors.New("DNS webhook must be an https:// URL.")
			}
		default:
			return ACMEView{}, errors.New("Choose Cloudflare or Webhook for DNS-01 validation.")
		}
	}
	in.AccountKey = m.cfg.AccountKey
	in.LastRun = m.cfg.LastRun
	in.LastOK = m.cfg.LastOK
	in.LastError = m.cfg.LastError
	m.cfg = in
	if err := m.saveLocked(); err != nil {
		return ACMEView{}, err
	}
	return ACMEView{
		Enabled:      m.cfg.Enabled,
		Domain:       m.cfg.Domain,
		Email:        m.cfg.Email,
		CA:           m.cfg.CA,
		DirectoryURL: m.cfg.DirectoryURL,
		Provider:     m.cfg.Provider,
		HasToken:     m.cfg.Token != "",
		WebhookURL:   m.cfg.WebhookURL,
		LastRun:      m.cfg.LastRun,
		LastOK:       m.cfg.LastOK,
		LastError:    m.cfg.LastError,
	}, nil
}

func (m *acmeManager) needsRenewal() bool {
	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()
	if !cfg.Enabled || cfg.Domain == "" {
		return false
	}
	ci := m.certs.info()
	if !ci.Custom || ci.Expired || ci.ExpiringSoon {
		return true
	}
	for _, s := range ci.SANs {
		if strings.EqualFold(s, cfg.Domain) {
			return false
		}
	}
	return true
}

func (m *acmeManager) runLoop(onRenew func(info CertInfo, err error)) {
	t := time.NewTicker(12 * time.Hour)
	defer t.Stop()
	for range t.C {
		if !m.needsRenewal() {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		info, err := m.Renew(ctx)
		cancel()
		if onRenew != nil {
			onRenew(info, err)
		}
	}
}

// Renew issues or renews the configured domain certificate via RFC 8555 DNS-01
// and hot-reloads it into certStore with zero downtime.
func (m *acmeManager) Renew(ctx context.Context) (CertInfo, error) {
	if !m.renewMu.TryLock() {
		return CertInfo{}, errors.New("A certificate renewal is already in progress.")
	}
	defer m.renewMu.Unlock()

	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()
	if !cfg.Enabled || cfg.Domain == "" {
		return CertInfo{}, errors.New("Enable ACME and enter a domain name first.")
	}

	acctKey, err := m.ensureAccountKey()
	if err != nil {
		return CertInfo{}, err
	}

	dirURL := acmeLetsEncrypt
	switch cfg.CA {
	case "staging":
		dirURL = acmeLetsEncryptStaging
	case "custom":
		dirURL = cfg.DirectoryURL
	}

	now := time.Now().UTC()
	certPEM, keyPEM, err := m.obtainCert(ctx, dirURL, acctKey, cfg)
	if err != nil {
		m.mu.Lock()
		m.cfg.LastRun = &now
		m.cfg.LastError = err.Error()
		_ = m.saveLocked()
		m.mu.Unlock()
		return CertInfo{}, err
	}
	info, err := m.certs.install(certPEM, keyPEM)
	m.mu.Lock()
	m.cfg.LastRun = &now
	if err != nil {
		m.cfg.LastError = err.Error()
	} else {
		m.cfg.LastOK = &now
		m.cfg.LastError = ""
	}
	_ = m.saveLocked()
	m.mu.Unlock()
	return info, err
}

func (m *acmeManager) ensureAccountKey() (*ecdsa.PrivateKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.AccountKey != "" {
		if blk, _ := pem.Decode([]byte(m.cfg.AccountKey)); blk != nil {
			if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				return k, nil
			}
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	kb, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	m.cfg.AccountKey = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
	_ = m.saveLocked()
	return k, nil
}

// --- minimal RFC 8555 ACME DNS-01 client (stdlib only) ----------------------

type acmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
}

type acmeClient struct {
	hc    *http.Client
	key   *ecdsa.PrivateKey
	kid   string
	nonce string
	dir   acmeDirectory
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func jwkMap(pub *ecdsa.PublicKey) map[string]string {
	size := (pub.Curve.Params().BitSize + 7) / 8
	x := pub.X.FillBytes(make([]byte, size))
	y := pub.Y.FillBytes(make([]byte, size))
	return map[string]string{"crv": "P-256", "kty": "EC", "x": b64u(x), "y": b64u(y)}
}

func jwkThumbprint(pub *ecdsa.PublicKey) string {
	// RFC 7638 canonical JSON key order: crv, kty, x, y
	j := jwkMap(pub)
	canon := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, j["crv"], j["kty"], j["x"], j["y"])
	sum := sha256.Sum256([]byte(canon))
	return b64u(sum[:])
}

func (c *acmeClient) getNonce(ctx context.Context) (string, error) {
	if c.nonce != "" {
		n := c.nonce
		c.nonce = ""
		return n, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.dir.NewNonce, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	n := resp.Header.Get("Replay-Nonce")
	if n == "" {
		return "", errors.New("ACME server did not return a Replay-Nonce")
	}
	return n, nil
}

func (c *acmeClient) postJWS(ctx context.Context, target string, payload any) (*http.Response, []byte, error) {
	for attempt := 0; attempt < 2; attempt++ {
		nonce, err := c.getNonce(ctx)
		if err != nil {
			return nil, nil, err
		}
		prot := map[string]any{"alg": "ES256", "nonce": nonce, "url": target}
		if c.kid != "" {
			prot["kid"] = c.kid
		} else {
			prot["jwk"] = jwkMap(&c.key.PublicKey)
		}
		pb, _ := json.Marshal(prot)
		prot64 := b64u(pb)
		var pay64 string
		if payload != nil {
			jb, err := json.Marshal(payload)
			if err != nil {
				return nil, nil, err
			}
			pay64 = b64u(jb)
		}
		signingInput := prot64 + "." + pay64
		digest := sha256.Sum256([]byte(signingInput))
		r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
		if err != nil {
			return nil, nil, err
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		body, _ := json.Marshal(map[string]string{
			"protected": prot64,
			"payload":   pay64,
			"signature": b64u(sig),
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		resp, err := c.hc.Do(req)
		if err != nil {
			return nil, nil, err
		}
		if n := resp.Header.Get("Replay-Nonce"); n != "" {
			c.nonce = n
		}
		rb, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()
		if resp.StatusCode == 400 && bytes.Contains(rb, []byte("badNonce")) && attempt == 0 {
			continue
		}
		if resp.StatusCode >= 300 {
			var ae struct {
				Detail string `json:"detail"`
				Type   string `json:"type"`
			}
			_ = json.Unmarshal(rb, &ae)
			if ae.Detail != "" {
				return resp, rb, fmt.Errorf("ACME: %s", ae.Detail)
			}
			return resp, rb, fmt.Errorf("ACME returned HTTP %d", resp.StatusCode)
		}
		return resp, rb, nil
	}
	return nil, nil, errors.New("ACME request failed after nonce retry")
}

func (m *acmeManager) obtainCert(ctx context.Context, dirURL string, acctKey *ecdsa.PrivateKey, cfg ACMEConfig) (certPEM, keyPEM []byte, err error) {
	ac := &acmeClient{hc: m.client, key: acctKey}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dirURL, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("could not reach ACME directory: %v", err)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&ac.dir)
	resp.Body.Close()
	if err != nil || ac.dir.NewOrder == "" || ac.dir.NewAccount == "" || ac.dir.NewNonce == "" {
		return nil, nil, errors.New("invalid ACME directory response")
	}

	acctPayload := map[string]any{"termsOfServiceAgreed": true}
	if cfg.Email != "" {
		acctPayload["contact"] = []string{"mailto:" + cfg.Email}
	}
	aresp, _, err := ac.postJWS(ctx, ac.dir.NewAccount, acctPayload)
	if err != nil {
		return nil, nil, err
	}
	ac.kid = aresp.Header.Get("Location")
	if ac.kid == "" {
		return nil, nil, errors.New("ACME server did not return account URL")
	}

	oresp, obody, err := ac.postJWS(ctx, ac.dir.NewOrder, map[string]any{
		"identifiers": []map[string]string{{"type": "dns", "value": cfg.Domain}},
	})
	if err != nil {
		return nil, nil, err
	}
	orderURL := oresp.Header.Get("Location")
	var order struct {
		Status         string   `json:"status"`
		Authorizations []string `json:"authorizations"`
		Finalize       string   `json:"finalize"`
		Certificate    string   `json:"certificate"`
	}
	if err := json.Unmarshal(obody, &order); err != nil {
		return nil, nil, err
	}

	thumb := jwkThumbprint(&acctKey.PublicKey)
	for _, authzURL := range order.Authorizations {
		_, abody, err := ac.postJWS(ctx, authzURL, nil)
		if err != nil {
			return nil, nil, err
		}
		var authz struct {
			Status     string `json:"status"`
			Challenges []struct {
				Type   string `json:"type"`
				URL    string `json:"url"`
				Token  string `json:"token"`
				Status string `json:"status"`
			} `json:"challenges"`
		}
		if err := json.Unmarshal(abody, &authz); err != nil {
			return nil, nil, err
		}
		if authz.Status == "valid" {
			continue
		}
		var chURL, chToken string
		for _, ch := range authz.Challenges {
			if ch.Type == "dns-01" {
				chURL, chToken = ch.URL, ch.Token
				break
			}
		}
		if chURL == "" {
			return nil, nil, errors.New("ACME server did not offer a dns-01 challenge")
		}
		keyAuth := chToken + "." + thumb
		txtSum := sha256.Sum256([]byte(keyAuth))
		txtVal := b64u(txtSum[:])
		fqdn := "_acme-challenge." + cfg.Domain

		cleanup, err := m.presentDNS01(ctx, cfg, fqdn, txtVal)
		if err != nil {
			return nil, nil, err
		}
		defer cleanup()

		if m.propagationWait > 0 {
			select {
			case <-time.After(m.propagationWait):
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
		if _, _, err := ac.postJWS(ctx, chURL, map[string]any{}); err != nil {
			return nil, nil, err
		}
		// Poll authorization until valid or invalid.
		for tries := 0; tries < 30; tries++ {
			_, pb, err := ac.postJWS(ctx, authzURL, nil)
			if err != nil {
				return nil, nil, err
			}
			var st struct {
				Status string `json:"status"`
			}
			_ = json.Unmarshal(pb, &st)
			if st.Status == "valid" {
				break
			}
			if st.Status == "invalid" {
				return nil, nil, errors.New("DNS-01 validation failed; check your DNS token and domain")
			}
			select {
			case <-time.After(2 * time.Second):
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
	}

	// Generate fresh ECDSA P-256 certificate key and CSR.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cfg.Domain},
		DNSNames: []string{cfg.Domain},
	}, leafKey)
	if err != nil {
		return nil, nil, err
	}
	_, fbody, err := ac.postJWS(ctx, order.Finalize, map[string]string{"csr": b64u(csrDER)})
	if err != nil {
		return nil, nil, err
	}
	_ = json.Unmarshal(fbody, &order)

	// Poll order until certificate URL is ready.
	for tries := 0; tries < 30 && order.Certificate == ""; tries++ {
		if orderURL == "" {
			break
		}
		select {
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
		_, pb, err := ac.postJWS(ctx, orderURL, nil)
		if err != nil {
			return nil, nil, err
		}
		_ = json.Unmarshal(pb, &order)
		if order.Status == "invalid" {
			return nil, nil, errors.New("ACME order became invalid")
		}
	}
	if order.Certificate == "" {
		return nil, nil, errors.New("ACME server did not issue a certificate in time")
	}
	_, certChain, err := ac.postJWS(ctx, order.Certificate, nil)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, nil, err
	}
	return certChain, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), nil
}

func (m *acmeManager) presentDNS01(ctx context.Context, cfg ACMEConfig, fqdn, value string) (func(), error) {
	switch cfg.Provider {
	case "cloudflare":
		return m.cloudflarePresent(ctx, cfg.Token, cfg.Domain, fqdn, value)
	case "webhook":
		return m.webhookPresent(ctx, cfg.WebhookURL, cfg.Token, cfg.Domain, fqdn, value)
	default:
		return nil, errors.New("unsupported DNS-01 provider")
	}
}

func (m *acmeManager) cloudflarePresent(ctx context.Context, token, domain, fqdn, value string) (func(), error) {
	cfReq := func(method, path string, body any) (json.RawMessage, error) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, m.cfBase+path, rd)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := m.client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		var out struct {
			Success bool            `json:"success"`
			Result  json.RawMessage `json:"result"`
			Errors  []struct {
				Message string `json:"message"`
			} `json:"errors"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
			return nil, fmt.Errorf("Cloudflare HTTP %d", resp.StatusCode)
		}
		if !out.Success {
			if len(out.Errors) > 0 {
				return nil, fmt.Errorf("Cloudflare: %s", out.Errors[0].Message)
			}
			return nil, fmt.Errorf("Cloudflare HTTP %d", resp.StatusCode)
		}
		return out.Result, nil
	}

	labels := strings.Split(domain, ".")
	zoneID := ""
	for i := 0; i < len(labels)-1 && zoneID == ""; i++ {
		res, err := cfReq(http.MethodGet, "/zones?"+url.Values{"name": {strings.Join(labels[i:], ".")}}.Encode(), nil)
		if err != nil {
			return nil, err
		}
		var zs []struct{ ID string }
		_ = json.Unmarshal(res, &zs)
		if len(zs) > 0 {
			zoneID = zs[0].ID
		}
	}
	if zoneID == "" {
		return nil, errors.New("Cloudflare: no matching zone found for this domain")
	}
	res, err := cfReq(http.MethodPost, "/zones/"+zoneID+"/dns_records", map[string]any{
		"type":    "TXT",
		"name":    fqdn,
		"content": value,
		"ttl":     60,
	})
	if err != nil {
		return nil, err
	}
	var rec struct{ ID string }
	_ = json.Unmarshal(res, &rec)
	cleanup := func() {
		if rec.ID == "" {
			return
		}
		cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(cctx, http.MethodDelete, m.cfBase+"/zones/"+zoneID+"/dns_records/"+rec.ID, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		if resp, err := m.client.Do(req); err == nil {
			resp.Body.Close()
		}
	}
	return cleanup, nil
}

func (m *acmeManager) webhookPresent(ctx context.Context, endpoint, token, domain, fqdn, value string) (func(), error) {
	call := func(cctx context.Context, action string) error {
		b, _ := json.Marshal(map[string]string{
			"action": action,
			"domain": domain,
			"fqdn":   fqdn,
			"value":  value,
		})
		req, err := http.NewRequestWithContext(cctx, http.MethodPost, endpoint, bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := m.client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("DNS webhook returned HTTP %d", resp.StatusCode)
		}
		return nil
	}
	if err := call(ctx, "present"); err != nil {
		return nil, err
	}
	return func() {
		cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := call(cctx, "cleanup"); err != nil {
			slog.Warn("acme webhook cleanup", "err", err)
		}
	}, nil
}

// unused big import guard if needed — keep helper for serial generation in tests.
var _ = big.NewInt
