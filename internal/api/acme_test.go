package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestACMEDNS01EndToEndWithInMemoryCA(t *testing.T) {
	dir := t.TempDir()
	cs := newCertStore(dir)
	if err := cs.loadInitial(); err != nil {
		t.Fatal(err)
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var presentedFQDN, presentedVal string
	cleanedUp := false
	var issuedCertPEM []byte

	jsonResp := func(code int, hdr map[string]string, v any) *http.Response {
		b, _ := json.Marshal(v)
		h := http.Header{"Content-Type": []string{"application/json"}, "Replay-Nonce": []string{"nonce-123"}}
		for k, val := range hdr {
			h.Set(k, val)
		}
		return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(bytes.NewReader(b))}
	}

	mgr := newACMEManager(dir, cs)
	mgr.propagationWait = 0
	mgr.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case "https://acme.test/dir":
			return jsonResp(200, nil, map[string]string{
				"newNonce":   "https://acme.test/nonce",
				"newAccount": "https://acme.test/acct",
				"newOrder":   "https://acme.test/order",
			}), nil
		case "https://acme.test/nonce":
			return &http.Response{StatusCode: 200, Header: http.Header{"Replay-Nonce": []string{"n1"}}, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		case "https://acme.test/acct":
			return jsonResp(201, map[string]string{"Location": "https://acme.test/acct/1"}, map[string]string{"status": "valid"}), nil
		case "https://acme.test/order":
			return jsonResp(201, map[string]string{"Location": "https://acme.test/order/1"}, map[string]any{
				"status":         "pending",
				"authorizations": []string{"https://acme.test/authz/1"},
				"finalize":       "https://acme.test/finalize/1",
			}), nil
		case "https://acme.test/authz/1":
			st := "pending"
			if presentedVal != "" {
				st = "valid"
			}
			return jsonResp(200, nil, map[string]any{
				"status": st,
				"challenges": []map[string]string{{
					"type": "dns-01", "url": "https://acme.test/chal/1", "token": "tok-abc", "status": st,
				}},
			}), nil
		case "https://acme.test/chal/1":
			return jsonResp(200, nil, map[string]string{"status": "valid"}), nil
		case "https://acme.test/finalize/1":
			var jws struct{ Payload string }
			_ = json.NewDecoder(r.Body).Decode(&jws)
			pb, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
			var fin struct{ CSR string }
			_ = json.Unmarshal(pb, &fin)
			csrDER, _ := base64.RawURLEncoding.DecodeString(fin.CSR)
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				t.Fatalf("bad CSR: %v", err)
			}
			tpl := &x509.Certificate{
				SerialNumber: big.NewInt(99),
				Subject:      pkix.Name{CommonName: csr.DNSNames[0]},
				DNSNames:     csr.DNSNames,
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(90 * 24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, csr.PublicKey, caKey)
			issuedCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			return jsonResp(200, nil, map[string]string{"status": "valid", "certificate": "https://acme.test/cert/1"}), nil
		case "https://acme.test/cert/1":
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/pem-certificate-chain"}}, Body: io.NopCloser(bytes.NewReader(issuedCertPEM))}, nil
		case "https://dns-hook.test/hook":
			var body struct{ Action, Domain, FQDN, Value string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Action == "present" {
				presentedFQDN, presentedVal = body.FQDN, body.Value
			} else if body.Action == "cleanup" {
				cleanedUp = true
			}
			return jsonResp(200, nil, map[string]bool{"ok": true}), nil
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
			return nil, nil
		}
	})}

	v, err := mgr.update(ACMEConfig{
		Enabled:      true,
		Domain:       "gw.corp.example",
		Email:        "ops@corp.example",
		CA:           "custom",
		DirectoryURL: "https://acme.test/dir",
		Provider:     "webhook",
		WebhookURL:   "https://dns-hook.test/hook",
		Token:        "hook-secret",
	})
	if err != nil || !v.Enabled || !v.HasToken {
		t.Fatalf("update failed: %+v %v", v, err)
	}
	if !mgr.needsRenewal() {
		t.Fatal("expected initial self-signed cert to require ACME renewal")
	}

	info, err := mgr.Renew(context.Background())
	if err != nil {
		t.Fatalf("Renew failed: %v", err)
	}
	if !info.Custom || info.Subject != "gw.corp.example" || !cs.hostMatchesCustomSAN("gw.corp.example") {
		t.Fatalf("unexpected issued cert info: %+v", info)
	}
	if presentedFQDN != "_acme-challenge.gw.corp.example" || presentedVal == "" || !cleanedUp {
		t.Fatalf("DNS-01 lifecycle mismatch: fqdn=%q val=%q cleanup=%v", presentedFQDN, presentedVal, cleanedUp)
	}
	if mgr.needsRenewal() {
		t.Fatal("freshly issued 90-day cert should not need renewal")
	}
	// Secret token must be preserved on subsequent update when omitted.
	v2, err := mgr.update(ACMEConfig{
		Enabled: true, Domain: "gw.corp.example", Email: "sec@corp.example",
		CA: "custom", DirectoryURL: "https://acme.test/dir", Provider: "webhook", WebhookURL: "https://dns-hook.test/hook",
	})
	if err != nil || !v2.HasToken || !strings.EqualFold(v2.Email, "sec@corp.example") {
		t.Fatalf("update without token lost token: %+v %v", v2, err)
	}
}
