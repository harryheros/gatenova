package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// dnsnovaClient talks only to an allowlisted set of endpoints on DNSNova's
// local Unix control socket (/run/dnsnova/control.sock).
type dnsnovaClient struct {
	sock string
	http *http.Client
}

func newDNSNovaClient(sock string) *dnsnovaClient {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}
	return &dnsnovaClient{
		sock: sock,
		http: &http.Client{Timeout: 3 * time.Second, Transport: tr},
	}
}

type dnsnovaStatus struct {
	Version    string                 `json:"version"`
	Started    time.Time              `json:"started"`
	Mode       string                 `json:"mode"`
	ServesDNS  bool                   `json:"serves_dns"`
	Listeners  map[string][]string    `json:"listeners"`
	Filter     dnsnovaFilterStatus    `json:"filter"`
	Recursion  dnsnovaRecursionStatus `json:"recursion"`
	HostsFiles struct {
		Files    int      `json:"files"`
		Names    int      `json:"names"`
		Problems []string `json:"problems"`
	} `json:"hosts_files"`
	Warnings []string `json:"warnings"`
}

type dnsnovaFilterStatus struct {
	Enabled bool                `json:"enabled"`
	Rules   int                 `json:"rules"`
	Lists   []dnsnovaListStatus `json:"lists"`
}

type dnsnovaListStatus struct {
	Source  string    `json:"source"`
	Rules   int       `json:"rules"`
	Skipped int       `json:"skipped"`
	Updated time.Time `json:"updated"`
	Checked time.Time `json:"checked"`
	Error   string    `json:"error"`
}

type dnsnovaUpstream struct {
	Address   string    `json:"address"`
	Role      string    `json:"role"`
	Healthy   bool      `json:"healthy"`
	Idle      bool      `json:"idle"`
	LatencyMS float64   `json:"latency_ms"`
	Queries   uint64    `json:"queries"`
	Errors    uint64    `json:"errors"`
	LastOK    time.Time `json:"last_ok"`
	LastError time.Time `json:"last_error"`
}

type dnsnovaRecursionStatus struct {
	Enabled           bool    `json:"enabled"`
	DNSSEC            bool    `json:"dnssec"`
	QNameMinimisation bool    `json:"qname_minimisation"`
	Fallback          bool    `json:"fallback"`
	Healthy           bool    `json:"healthy"`
	Queries           int64   `json:"queries"`
	Timeouts          int64   `json:"timeouts"`
	Secure            int64   `json:"secure"`
	Insecure          int64   `json:"insecure"`
	Bogus             int64   `json:"bogus"`
	Fallbacks         int64   `json:"fallbacks"`
	Intercepted       bool    `json:"intercepted"`
	LookupP50MS       float64 `json:"lookup_p50_ms"`
	LookupP95MS       float64 `json:"lookup_p95_ms"`
}

// DNSFilterWhy is the response from POST /v1/dns/filter/why.
type DNSFilterWhy struct {
	Enabled   bool     `json:"enabled"`
	Blocked   bool     `json:"blocked"`
	BlockedBy []string `json:"blocked_by"`
	AllowedBy []string `json:"allowed_by"`
}

// DNSNODStatus is the informational newly observed domains payload.
type DNSNODStatus struct {
	On    bool `json:"on"`
	State struct {
		Learning   bool      `json:"learning"`
		LearnUntil time.Time `json:"learn_until,omitzero"`
		Total      int64     `json:"total"`
		Since      time.Time `json:"since,omitzero"`
	} `json:"state"`
	Domains []DNSNODEntry `json:"domains"`
}

type DNSNODEntry struct {
	Time   time.Time `json:"time"`
	Domain string    `json:"domain"`
	Name   string    `json:"name"`
	Client string    `json:"client"`
	Type   string    `json:"type"`
}

// DNSQueryLogResponse is the ephemeral in-memory query capture view.
type DNSQueryLogResponse struct {
	State struct {
		On      bool      `json:"on"`
		Until   time.Time `json:"until,omitzero"`
		FullIP  bool      `json:"full_ip"`
		Stopped time.Time `json:"stopped,omitzero"`
		Count   int       `json:"count"`
	} `json:"state"`
	Entries []DNSQueryLogEntry `json:"entries"`
}

type DNSQueryLogEntry struct {
	Time      time.Time `json:"time"`
	Client    string    `json:"client"`
	Proto     string    `json:"proto"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	Rcode     string    `json:"rcode"`
	Source    string    `json:"source"`
	MS        float64   `json:"ms"`
	Filtered  bool      `json:"filtered"`
	Group     string    `json:"group,omitempty"`
	NewDomain bool      `json:"new_domain,omitempty"`
}

type dnsnovaStats struct {
	Sources map[string]uint64 `json:"sources"`
}

type dnsnovaClientsResponse struct {
	On      bool                  `json:"on"`
	Clients []dnsnovaClientRecord `json:"clients"`
}

type dnsnovaClientRecord struct {
	Client       string               `json:"client"`
	Group        string               `json:"group,omitempty"`
	Queries      int64                `json:"queries"`
	Blocked      int64                `json:"blocked"`
	BlockedCNAME int64                `json:"blocked_cname"`
	BlockedGroup int64                `json:"blocked_group"`
	LastSeen     time.Time            `json:"last_seen"`
	TopBlocked   []dnsnovaDomainCount `json:"top_blocked,omitempty"`
}

type dnsnovaDomainCount struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

func (c *dnsnovaClient) getJSON(ctx context.Context, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost"+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("dnsnova %s: HTTP %d %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(dst)
}

func (c *dnsnovaClient) postEmpty(ctx context.Context, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost"+path, bytes.NewReader([]byte("{}")))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("dnsnova %s: HTTP %d %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (c *dnsnovaClient) Status(ctx context.Context) (*dnsnovaStatus, error) {
	var st dnsnovaStatus
	if err := c.getJSON(ctx, "/api/v1/status", &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (c *dnsnovaClient) Upstreams(ctx context.Context) ([]dnsnovaUpstream, error) {
	var resp struct {
		Upstreams []dnsnovaUpstream `json:"upstreams"`
	}
	if err := c.getJSON(ctx, "/api/v1/upstreams", &resp); err != nil {
		return nil, err
	}
	return resp.Upstreams, nil
}

func (c *dnsnovaClient) Stats(ctx context.Context, span string) (*dnsnovaStats, error) {
	if span != "1h" && span != "24h" && span != "7d" && span != "30d" {
		span = "24h"
	}
	var st dnsnovaStats
	if err := c.getJSON(ctx, "/api/v1/stats?range="+url.QueryEscape(span), &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (c *dnsnovaClient) postJSON(ctx context.Context, path string, body any, dst any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost"+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("dnsnova %s: HTTP %d %s", path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if dst != nil && resp.StatusCode != http.StatusNoContent {
		return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(dst)
	}
	return nil
}

func (c *dnsnovaClient) deletePath(ctx context.Context, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, "http://localhost"+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("dnsnova DELETE %s: HTTP %d %s", path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (c *dnsnovaClient) UpdateFilter(ctx context.Context) error {
	return c.postEmpty(ctx, "/api/v1/filter/update")
}

func (c *dnsnovaClient) ClearCache(ctx context.Context) error {
	return c.postEmpty(ctx, "/api/v1/cache/clear")
}

func (c *dnsnovaClient) FilterWhy(ctx context.Context, name string) (*DNSFilterWhy, error) {
	var out DNSFilterWhy
	if err := c.postJSON(ctx, "/api/v1/filter/why", map[string]string{"name": name}, &out); err != nil {
		return nil, err
	}
	if out.BlockedBy == nil {
		out.BlockedBy = []string{}
	}
	if out.AllowedBy == nil {
		out.AllowedBy = []string{}
	}
	return &out, nil
}

func (c *dnsnovaClient) NOD(ctx context.Context) (*DNSNODStatus, error) {
	var out DNSNODStatus
	if err := c.getJSON(ctx, "/api/v1/nod", &out); err != nil {
		return nil, err
	}
	if out.Domains == nil {
		out.Domains = []DNSNODEntry{}
	}
	return &out, nil
}

func (c *dnsnovaClient) QueryLog(ctx context.Context, limit int, query string) (*DNSQueryLogResponse, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	p := fmt.Sprintf("/api/v1/querylog?limit=%d&q=%s", limit, url.QueryEscape(query))
	var out DNSQueryLogResponse
	if err := c.getJSON(ctx, p, &out); err != nil {
		return nil, err
	}
	if out.Entries == nil {
		out.Entries = []DNSQueryLogEntry{}
	}
	return &out, nil
}

func (c *dnsnovaClient) StartQueryLog(ctx context.Context, minutes int, fullIP bool) (*DNSQueryLogResponse, error) {
	var out DNSQueryLogResponse
	body := map[string]any{"minutes": minutes, "full_ip": fullIP}
	if err := c.postJSON(ctx, "/api/v1/querylog", body, &out); err != nil {
		return nil, err
	}
	if out.Entries == nil {
		out.Entries = []DNSQueryLogEntry{}
	}
	return &out, nil
}

func (c *dnsnovaClient) StopQueryLog(ctx context.Context) error {
	return c.deletePath(ctx, "/api/v1/querylog")
}

func (c *dnsnovaClient) Clients(ctx context.Context, limit int) (*dnsnovaClientsResponse, error) {
	if limit <= 0 || limit > 1024 {
		limit = 512
	}
	var out dnsnovaClientsResponse
	if err := c.getJSON(ctx, fmt.Sprintf("/api/v1/clients?limit=%d", limit), &out); err != nil {
		return nil, err
	}
	if out.Clients == nil {
		out.Clients = []dnsnovaClientRecord{}
	}
	return &out, nil
}

// ProbeLocalDNS sends a direct raw DNS A query over UDP or TCP to addr
// (bypassing libc, /etc/resolv.conf, systemd-resolved, and WAN) and verifies
// that the response has RCODE=NOERROR and an IN A answer matching expectIP.
func ProbeLocalDNS(ctx context.Context, network, addr, fqdn, expectIP string) error {
	want, err := netip.ParseAddr(strings.TrimSpace(expectIP))
	if err != nil || !want.Is4() {
		return fmt.Errorf("invalid expected IPv4 address %q", expectIP)
	}
	query, txid, err := buildDNSAQuery(fqdn)
	if err != nil {
		return err
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	}

	var resp []byte
	switch network {
	case "tcp", "tcp4", "tcp6":
		framed := make([]byte, 2+len(query))
		binary.BigEndian.PutUint16(framed[:2], uint16(len(query)))
		copy(framed[2:], query)
		if _, err := conn.Write(framed); err != nil {
			return err
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n < 12 || n > 65535 {
			return fmt.Errorf("invalid DNS TCP response length %d", n)
		}
		resp = make([]byte, n)
		if _, err := io.ReadFull(conn, resp); err != nil {
			return err
		}
	default:
		if _, err := conn.Write(query); err != nil {
			return err
		}
		buf := make([]byte, 1500)
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}
		resp = buf[:n]
	}

	return verifyDNSAResponse(resp, txid, want.As4())
}

func buildDNSAQuery(fqdn string) ([]byte, uint16, error) {
	name := strings.TrimSuffix(strings.TrimSpace(fqdn), ".")
	if name == "" {
		return nil, 0, errors.New("empty DNS name")
	}
	var idBuf [2]byte
	if _, err := rand.Read(idBuf[:]); err != nil {
		return nil, 0, err
	}
	txid := binary.BigEndian.Uint16(idBuf[:])
	if txid == 0 {
		txid = 0x1234
	}
	var msg []byte
	msg = binary.BigEndian.AppendUint16(msg, txid)
	msg = binary.BigEndian.AppendUint16(msg, 0x0100) // standard query, RD=1
	msg = binary.BigEndian.AppendUint16(msg, 1)      // QDCOUNT
	msg = binary.BigEndian.AppendUint16(msg, 0)      // ANCOUNT
	msg = binary.BigEndian.AppendUint16(msg, 0)      // NSCOUNT
	msg = binary.BigEndian.AppendUint16(msg, 0)      // ARCOUNT
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, 0, fmt.Errorf("invalid DNS label %q", label)
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)                        // root label
	msg = binary.BigEndian.AppendUint16(msg, 1) // QTYPE = A
	msg = binary.BigEndian.AppendUint16(msg, 1) // QCLASS = IN
	return msg, txid, nil
}

func verifyDNSAResponse(resp []byte, txid uint16, want [4]byte) error {
	if len(resp) < 12 {
		return errors.New("truncated DNS header")
	}
	if got := binary.BigEndian.Uint16(resp[0:2]); got != txid {
		return fmt.Errorf("DNS transaction ID mismatch: got %04x want %04x", got, txid)
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 {
		return errors.New("DNS packet is not a response")
	}
	if rcode := flags & 0x000f; rcode != 0 {
		return fmt.Errorf("DNS RCODE %d (expected NOERROR)", rcode)
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		next, err := skipDNSName(resp, off)
		if err != nil {
			return err
		}
		if next+4 > len(resp) {
			return errors.New("truncated DNS question")
		}
		off = next + 4
	}
	for i := 0; i < an; i++ {
		next, err := skipDNSName(resp, off)
		if err != nil {
			return err
		}
		if next+10 > len(resp) {
			return errors.New("truncated DNS answer")
		}
		rtype := binary.BigEndian.Uint16(resp[next : next+2])
		rclass := binary.BigEndian.Uint16(resp[next+2 : next+4])
		rdlen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(resp) {
			return errors.New("truncated DNS rdata")
		}
		if rtype == 1 && rclass == 1 && rdlen == 4 {
			if bytes.Equal(resp[rdataStart:rdataStart+4], want[:]) {
				return nil
			}
		}
		off = rdataStart + rdlen
	}
	return fmt.Errorf("DNS response had no A record matching %d.%d.%d.%d", want[0], want[1], want[2], want[3])
}

func skipDNSName(msg []byte, off int) (int, error) {
	for steps := 0; steps < 128; steps++ {
		if off >= len(msg) {
			return 0, errors.New("truncated DNS name")
		}
		l := int(msg[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xc0 == 0xc0 {
			if off+1 >= len(msg) {
				return 0, errors.New("truncated DNS pointer")
			}
			return off + 2, nil
		}
		if l&0xc0 != 0 {
			return 0, errors.New("invalid DNS label length")
		}
		off += 1 + l
	}
	return 0, errors.New("DNS name compression loop")
}
