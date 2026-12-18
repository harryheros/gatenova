package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gatenova/internal/config"
)

func fakeProvider(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s.URL
}

func TestDDNSDuckDNS(t *testing.T) {
	var got string
	duckdnsURL = fakeProvider(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.RawQuery
		io.WriteString(w, "OK")
	})
	d := config.DDNS{Provider: config.DDNSDuckDNS, Hostname: "myhome.duckdns.org", Token: "t0k"}
	if err := ddnsUpdate(http.DefaultClient, d, "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	if got != "domains=myhome&ip=203.0.113.9&token=t0k" {
		t.Errorf("query %q", got)
	}
	duckdnsURL = fakeProvider(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "KO") })
	if err := ddnsUpdate(http.DefaultClient, d, "203.0.113.9"); err == nil {
		t.Error("KO accepted")
	}
}

func TestDDNSNoIP(t *testing.T) {
	for body, ok := range map[string]bool{"good 203.0.113.9": true, "nochg 203.0.113.9": true, "badauth": false, "nohost": false} {
		noipURL = fakeProvider(t, func(w http.ResponseWriter, r *http.Request) {
			u, p, _ := r.BasicAuth()
			if u != "me" || p != "pw" || r.URL.Query().Get("myip") != "203.0.113.9" || !strings.HasPrefix(r.UserAgent(), "GateNova/") {
				http.Error(w, "badagent", 400)
				return
			}
			io.WriteString(w, body)
		})
		err := ddnsUpdate(http.DefaultClient, config.DDNS{Provider: config.DDNSNoIP, Hostname: "me.ddns.net", Username: "me", Token: "pw"}, "203.0.113.9")
		if (err == nil) != ok {
			t.Errorf("%q: err = %v", body, err)
		}
	}
}

func TestDDNSDynv6AndCustom(t *testing.T) {
	dynv6URL = fakeProvider(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ipv4") != "203.0.113.9" || r.URL.Query().Get("token") != "t" {
			http.Error(w, "invalid", 401)
			return
		}
		io.WriteString(w, "addresses updated")
	})
	if err := ddnsUpdate(http.DefaultClient, config.DDNS{Provider: config.DDNSDynv6, Hostname: "h.dynv6.net", Token: "t"}, "203.0.113.9"); err != nil {
		t.Error(err)
	}
	var got string
	base := fakeProvider(t, func(w http.ResponseWriter, r *http.Request) { got = r.URL.RawQuery })
	d := config.DDNS{Provider: config.DDNSCustom, Hostname: "x.example.net", URL: base + "/u?h={hostname}&ip={ip}"}
	if err := ddnsUpdate(http.DefaultClient, d, "203.0.113.9"); err != nil || got != "h=x.example.net&ip=203.0.113.9" {
		t.Errorf("custom: %v %q", err, got)
	}
}

// Cloudflare: find the zone from the host name, then update the A record
// or create it.
func TestDDNSCloudflare(t *testing.T) {
	for _, exists := range []bool{true, false} {
		var calls []string
		cloudflareAPI = fakeProvider(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(403)
				io.WriteString(w, `{"success":false,"errors":[{"message":"Invalid token"}]}`)
				return
			}
			calls = append(calls, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
			switch {
			case r.URL.Path == "/zones" && r.URL.Query().Get("name") == "example.com":
				io.WriteString(w, `{"success":true,"result":[{"id":"z1","name":"example.com"}]}`)
			case r.URL.Path == "/zones":
				io.WriteString(w, `{"success":true,"result":[]}`)
			case r.URL.Path == "/zones/z1/dns_records" && r.Method == "GET":
				if exists {
					io.WriteString(w, `{"success":true,"result":[{"id":"r1","content":"198.51.100.1"}]}`)
				} else {
					io.WriteString(w, `{"success":true,"result":[]}`)
				}
			default:
				var body map[string]any
				json.NewDecoder(r.Body).Decode(&body)
				if body["content"] != "203.0.113.9" {
					w.WriteHeader(400)
				}
				io.WriteString(w, `{"success":true,"result":{}}`)
			}
		})
		d := config.DDNS{Provider: config.DDNSCloudflare, Hostname: "home.example.com", Token: "tok"}
		if err := ddnsUpdate(http.DefaultClient, d, "203.0.113.9"); err != nil {
			t.Fatalf("exists=%v: %v (%v)", exists, err, calls)
		}
		last := calls[len(calls)-1]
		if exists && last != "PATCH /zones/z1/dns_records/r1?" || !exists && last != "POST /zones/z1/dns_records?" {
			t.Errorf("exists=%v: calls %v", exists, calls)
		}
		d.Token = "bad"
		if err := ddnsUpdate(http.DefaultClient, d, "203.0.113.9"); err == nil || !strings.Contains(err.Error(), "Invalid token") {
			t.Errorf("bad token: %v", err)
		}
	}
}

func TestDDNSPrivateAddress(t *testing.T) {
	for ip, private := range map[string]bool{"100.64.12.34": true, "192.168.0.5": true, "10.1.2.3": true, "203.0.113.9": false} {
		if got := sharedAddress(ip); got != private {
			t.Errorf("sharedAddress(%s) = %v", ip, got)
		}
	}
}
