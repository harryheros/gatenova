package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"gatenova/internal/config"
)

// Provider endpoints; tests point them at local servers.
var (
	cloudflareAPI = "https://api.cloudflare.com/client/v4"
	duckdnsURL    = "https://www.duckdns.org/update"
	dynv6URL      = "https://dynv6.com/api/update"
	noipURL       = "https://dynupdate.no-ip.com/nic/update"
)

const ddnsRefresh = 24 * time.Hour // re-send even when nothing changed

// DDNSStatus is the last result for one entry.
type DDNSStatus struct {
	ID      string `json:"id"`
	IP      string `json:"ip"`      // address last sent successfully
	Updated int64  `json:"updated"` // unix seconds of that update
	Checked int64  `json:"checked"`
	Error   string `json:"error"`
}

type ddnsState struct {
	mu   sync.Mutex
	last map[string]DDNSStatus
}

// agentVersion is set by New; it goes into the User-Agent providers see.
var agentVersion = "1"

func userAgent() string {
	return "GateNova/" + agentVersion + " (+https://github.com/harryheros/gatenova)"
}

// sharedAddress reports addresses the internet cannot reach: the ISP put
// the router behind its own NAT, so DNS pointing here would not help.
func sharedAddress(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// ddnsLoop checks every minute and updates a name when its WAN address
// changed, after an error, or once a day.
func (a *Agent) ddnsLoop() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		a.ddnsRun("", false)
		<-t.C
	}
}

// ddnsRun updates every due entry, or only id when given (force sends it
// even if nothing changed).
func (a *Agent) ddnsRun(only string, force bool) {
	a.mu.Lock()
	entries := append([]config.DDNS(nil), a.running.DDNS...)
	a.mu.Unlock()
	ips := map[string]string{}
	for _, w := range a.health.Status(nil) {
		ips[w.ID] = w.IPv4
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" {
				return errors.New("refusing redirect to non-HTTPS URL")
			}
			if h := req.URL.Hostname(); h == "localhost" {
				return errors.New("refusing redirect to localhost")
			} else if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()) {
				return errors.New("refusing redirect to local address")
			}
			return nil
		},
	}
	now := time.Now()
	for _, d := range entries {
		if !d.Enabled || (only != "" && d.ID != only) {
			continue
		}
		a.ddns.mu.Lock()
		st := a.ddns.last[d.ID]
		a.ddns.mu.Unlock()
		st.ID, st.Checked = d.ID, now.Unix()
		ip := ips[d.WAN]
		switch {
		case ip == "":
			st.Error = "WAN interface has no IPv4 address."
		case sharedAddress(ip):
			st.Error = fmt.Sprintf("The WAN address %s is shared by your ISP (carrier-grade NAT), so the internet cannot reach this router at any name. Ask your ISP for a public IPv4 address.", ip)
		case !force && st.Error == "" && st.IP == ip && now.Sub(time.Unix(st.Updated, 0)) < ddnsRefresh:
			// Up to date.
		default:
			var err error
			if a.sys.DryRun() {
				err = nil
			} else {
				err = ddnsUpdate(client, d, ip)
			}
			if err != nil {
				if st.Error != err.Error() {
					a.events.Add(LevelWarn, "Dynamic DNS %s: %v", d.Hostname, err)
				}
				st.Error = err.Error()
			} else {
				if st.IP != ip || st.Error != "" {
					a.events.Add(LevelSuccess, "Dynamic DNS updated: %s points to %s", d.Hostname, ip)
				}
				st.IP, st.Updated, st.Error = ip, now.Unix(), ""
			}
		}
		a.ddns.mu.Lock()
		a.ddns.last[d.ID] = st
		a.ddns.mu.Unlock()
	}
}

// DDNSStatuses lists the state of every configured entry.
func (a *Agent) DDNSStatuses() []DDNSStatus {
	a.mu.Lock()
	entries := append([]config.DDNS(nil), a.running.DDNS...)
	a.mu.Unlock()
	a.ddns.mu.Lock()
	defer a.ddns.mu.Unlock()
	out := []DDNSStatus{}
	for _, d := range entries {
		st := a.ddns.last[d.ID]
		st.ID = d.ID
		out = append(out, st)
	}
	return out
}

func ddnsUpdate(client *http.Client, d config.DDNS, ip string) error {
	switch d.Provider {
	case config.DDNSDuckDNS:
		q := url.Values{"domains": {strings.TrimSuffix(d.Hostname, ".duckdns.org")}, "token": {d.Token}, "ip": {ip}}
		body, _, err := ddnsGet(client, duckdnsURL+"?"+q.Encode(), nil)
		if err != nil {
			return err
		}
		if strings.TrimSpace(body) != "OK" {
			return errors.New("DuckDNS refused the update; check the token and name")
		}
		return nil
	case config.DDNSDynv6:
		q := url.Values{"hostname": {d.Hostname}, "token": {d.Token}, "ipv4": {ip}}
		_, code, err := ddnsGet(client, dynv6URL+"?"+q.Encode(), nil)
		if err == nil && code != 200 {
			err = fmt.Errorf("dynv6 refused the update (HTTP %d); check the token and name", code)
		}
		return err
	case config.DDNSNoIP:
		q := url.Values{"hostname": {d.Hostname}, "myip": {ip}}
		body, _, err := ddnsGet(client, noipURL+"?"+q.Encode(), func(r *http.Request) { r.SetBasicAuth(d.Username, d.Token) })
		if err != nil {
			return err
		}
		f := strings.Fields(body)
		if len(f) > 0 && (f[0] == "good" || f[0] == "nochg") {
			return nil
		}
		msg := map[string]string{"badauth": "wrong username or password", "nohost": "hostname is not in your account",
			"!donator": "feature requires a paid account", "abuse": "hostname is blocked for abuse", "911": "No-IP service error; will retry later"}
		if len(f) > 0 && msg[f[0]] != "" {
			return errors.New("No-IP: " + msg[f[0]])
		}
		return fmt.Errorf("No-IP returned %q", strings.TrimSpace(body))
	case config.DDNSCustom:
		u := strings.NewReplacer("{hostname}", url.QueryEscape(d.Hostname), "{ip}", url.QueryEscape(ip)).Replace(d.URL)
		_, code, err := ddnsGet(client, u, nil)
		if err == nil && (code < 200 || code > 299) {
			err = fmt.Errorf("update URL returned HTTP %d", code)
		}
		return err
	case config.DDNSCloudflare:
		return cloudflareUpdate(client, d, ip)
	}
	return errors.New("unknown provider")
}

func ddnsGet(client *http.Client, u string, prep func(*http.Request)) (string, int, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", userAgent())
	if prep != nil {
		prep(req)
	}
	res, err := client.Do(req)
	if err != nil {
		// Unwrap *url.Error so tokens or credentials in the URL never enter logs or status.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return "", 0, fmt.Errorf("could not reach the provider: %w", err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	return string(b), res.StatusCode, nil
}

type cfResponse struct {
	Success bool `json:"success"`
	Errors  []struct {
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

func cloudflareCall(client *http.Client, token, method, path string, body any) (json.RawMessage, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, cloudflareAPI+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent())
	res, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("could not reach Cloudflare: %w", err)
	}
	defer res.Body.Close()
	var r cfResponse
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&r); err != nil {
		return nil, fmt.Errorf("Cloudflare returned HTTP %d", res.StatusCode)
	}
	if !r.Success {
		if len(r.Errors) > 0 {
			return nil, errors.New("Cloudflare: " + r.Errors[0].Message)
		}
		return nil, fmt.Errorf("Cloudflare returned HTTP %d", res.StatusCode)
	}
	return r.Result, nil
}

// cloudflareUpdate finds the zone that holds the name (trying the name
// itself, then each parent), then updates its A record or creates one.
func cloudflareUpdate(client *http.Client, d config.DDNS, ip string) error {
	labels := strings.Split(d.Hostname, ".")
	zone := ""
	for i := 0; i < len(labels)-1 && zone == ""; i++ {
		res, err := cloudflareCall(client, d.Token, "GET", "/zones?"+url.Values{"name": {strings.Join(labels[i:], ".")}}.Encode(), nil)
		if err != nil {
			return err
		}
		var zs []struct{ ID string }
		_ = json.Unmarshal(res, &zs)
		if len(zs) > 0 {
			zone = zs[0].ID
		}
	}
	if zone == "" {
		return errors.New("Cloudflare: no zone for this name is visible to the token (it needs Zone:Read and DNS:Edit)")
	}
	res, err := cloudflareCall(client, d.Token, "GET", "/zones/"+zone+"/dns_records?"+url.Values{"type": {"A"}, "name": {d.Hostname}}.Encode(), nil)
	if err != nil {
		return err
	}
	var recs []struct{ ID string }
	_ = json.Unmarshal(res, &recs)
	if len(recs) > 0 {
		_, err = cloudflareCall(client, d.Token, "PATCH", "/zones/"+zone+"/dns_records/"+recs[0].ID, map[string]any{"content": ip})
		return err
	}
	_, err = cloudflareCall(client, d.Token, "POST", "/zones/"+zone+"/dns_records",
		map[string]any{"type": "A", "name": d.Hostname, "content": ip, "ttl": 60, "proxied": false})
	return err
}
