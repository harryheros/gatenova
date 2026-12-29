package agent

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/dnsproxy"
	"gatenova/internal/gen"
)

func dryLog(d *Dry) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.Log)
}

func logIndex(log []string, line string) int {
	for i, l := range log {
		if strings.TrimSpace(l) == line {
			return i
		}
	}
	return -1
}

func TestEncryptedDNSApplyStartsForwarderFirst(t *testing.T) {
	a, d := newDry(t)
	d.mu.Lock()
	d.Log = nil
	d.mu.Unlock()
	c := a.State().Candidate.Clone()
	c.DNS.Upstream = config.DNSEncrypted
	c.DNS.Encrypted = config.EncryptedDNS{Provider: config.EncCloudflare, Protocol: "dot", Servers: []string{}}
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	res, err := a.Apply()
	if err != nil {
		t.Fatal(err)
	}
	if res.Confirm != nil || strings.Join(res.Reloaded, ",") != "dns" {
		t.Fatalf("reloaded %v, confirm %v", res.Reloaded, res.Confirm)
	}
	fi, err := os.Stat(d.path(gen.DNSNovaPath))
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("dnsnova settings: %v %v", fi, err)
	}
	log := dryLog(d)
	if logIndex(log, "systemctl reload-or-restart "+dnsNovaUnit) < 0 {
		t.Fatalf("dnsnova not reloaded:\n%s", strings.Join(log, "\n"))
	}
	if logIndex(log, "systemctl restart gatenova-dnsmasq.service") >= 0 {
		t.Fatalf("DNS-only change must not restart DHCP:\n%s", strings.Join(log, "\n"))
	}
	if logIndex(log, "systemctl restart "+dnsProxyUnit) >= 0 {
		t.Fatalf("legacy dns-proxy must not be started:\n%s", strings.Join(log, "\n"))
	}

	c = a.State().Candidate.Clone()
	c.DNS.Upstream = config.DNSAuto
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	b, err := d.ReadFile(gen.DNSNovaPath)
	if err != nil || !strings.Contains(string(b), `primary = ["udp://127.0.0.53:53"]`) {
		t.Fatalf("auto upstream not restored in dnsnova.toml: %v\n%s", err, b)
	}
}

func statusJSON(t *testing.T, st dnsproxy.Status) []byte {
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEncryptedState(t *testing.T) {
	cfg := config.Default([]string{"eth0", "eth1"})
	cfg.DNS.Upstream = config.DNSEncrypted
	servers := func(states ...string) []dnsproxy.ServerStatus {
		var out []dnsproxy.ServerStatus
		for i, s := range cfg.DNS.EncryptedServers() {
			out = append(out, dnsproxy.ServerStatus{Proto: s.Proto, Host: s.Host, Addr: s.Addr, Port: s.Port, State: states[i], LastError: "dial: connection refused"})
		}
		return out
	}
	now := time.Now()
	started := now.Add(-time.Minute)
	live := func(states ...string) []byte {
		return statusJSON(t, dnsproxy.Status{Started: started, Updated: now.Add(-3 * time.Second), Servers: servers(states...)})
	}
	for name, tc := range map[string]struct {
		raw      []byte
		err      error
		started  time.Time
		fallback bool
		want     string
	}{
		"just started, no file":  {nil, os.ErrNotExist, now.Add(-5 * time.Second), false, "starting"},
		"never came up":          {nil, os.ErrNotExist, started, false, "down"},
		"probes not done":        {live("unknown", "unknown"), nil, started, false, "starting"},
		"one answers":            {live("failing", "ok"), nil, started, false, "ok"},
		"none answers":           {live("failing", "failing"), nil, started, false, "down"},
		"none, fallback allowed": {live("failing", "failing"), nil, started, true, "fallback"},
		"stopped writing":        {statusJSON(t, dnsproxy.Status{Started: started, Updated: now.Add(-time.Minute), Servers: servers("ok", "ok")}), nil, started, false, "down"},
		"left from before a restart": {statusJSON(t, dnsproxy.Status{Started: now.Add(-time.Hour), Updated: now, Servers: servers("ok", "ok")}),
			nil, now.Add(-5 * time.Second), false, "starting"},
		"other servers (settings changed)": {statusJSON(t, dnsproxy.Status{Started: started, Updated: now,
			Servers: []dnsproxy.ServerStatus{{Proto: "dot", Host: "dns.quad9.net", Addr: "9.9.9.9", Port: 853, State: "ok"}}}), nil, now.Add(-5 * time.Second), false, "starting"},
	} {
		c := cfg.Clone()
		c.DNS.Encrypted.Fallback = tc.fallback
		got := encryptedState(c, tc.raw, tc.err, tc.started, now)
		if got.State != tc.want {
			t.Errorf("%s: state %s (%s), want %s", name, got.State, got.Message, tc.want)
		}
		if len(got.Servers) != 2 {
			t.Errorf("%s: %d servers listed", name, len(got.Servers))
		}
		if got.State == "down" && strings.Contains(name, "none") && !strings.Contains(got.Message, "connection refused") {
			t.Errorf("%s: message %q should say why", name, got.Message)
		}
	}
}

func TestDNSWatchEvents(t *testing.T) {
	a, _ := newDry(t)
	texts := func() []string {
		var out []string
		for _, e := range a.events.List(1000) {
			if strings.Contains(e.Text, "Encrypted DNS") {
				out = append(out, string(e.Level)+": "+e.Text)
			}
		}
		return out
	}
	steps := []*EncryptedInfo{
		{State: "starting"},
		{State: "ok"}, // first answer after starting: nothing to report
		{State: "down", Message: "No encrypted server is answering (dial: connection refused)"},
		{State: "down", Message: "No encrypted server is answering (dial: connection refused)"},
		{State: "ok"},
		nil, // switched off
		{State: "fallback", Message: "No encrypted server is answering (no answer in time); using your ISP's DNS servers, unencrypted"},
	}
	for _, s := range steps {
		a.dnsWatch(s)
	}
	got := texts()
	want := []string{
		"error: Encrypted DNS: no encrypted server is answering (dial: connection refused). Names that are not cached do not resolve.",
		"success: Encrypted DNS is answering again",
		"warn: Encrypted DNS: no encrypted server is answering (no answer in time); using your ISP's DNS servers, unencrypted.",
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// When the router's own traffic moves to another WAN, the forwarder is
// told to reconnect; nothing happens when the route stays.
func TestWANChangeResetsEncryptedDNS(t *testing.T) {
	k := &ruleKernel{Dry: &Dry{Root: t.TempDir()}}
	h := twoWANHealth(k)
	cfg := config.Default([]string{"eth0", "eth1"})
	cfg.DNS.Upstream = config.DNSEncrypted
	h.a.running = cfg
	h.a.health = h
	hup := "systemctl kill --signal=SIGHUP --kill-whom=main " + dnsNovaUnit
	count := func() int {
		n := 0
		for _, l := range dryLog(k.Dry) {
			if strings.TrimSpace(l) == hup {
				n++
			}
		}
		return n
	}
	h.reconcileRules() // first install
	h.reconcileRules() // unchanged
	time.Sleep(50 * time.Millisecond)
	if n := count(); n != 0 {
		t.Fatalf("%d resets without a route change", n)
	}
	h.mu.Lock()
	h.wans["wan1"].up = false
	h.mu.Unlock()
	h.reconcileRules()
	deadline := time.Now().Add(2 * time.Second)
	for count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if count() != 1 {
		t.Fatal("no reset after the router's traffic moved to WAN 2")
	}
}

func TestEncryptedStatusInDryRun(t *testing.T) {
	a, _ := newDry(t)
	c := a.State().Candidate.Clone()
	c.DNS.Upstream = config.DNSEncrypted
	c.DNS.DNSSEC = true
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	st := a.Status().DNS
	if st.Encrypted == nil || st.Encrypted.State != "ok" || len(st.Encrypted.Servers) != 2 || st.DNSSEC || st.Servers[0] != "1.1.1.1" {
		t.Fatalf("%+v", st)
	}
	c.DNS.Recursive = &config.RecursiveDNS{Enabled: true, QNameMinimisation: true, IPv6: true, Fallback: true}
	if err := a.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	if st = a.Status().DNS; !st.DNSSEC || st.Recursive == nil || !st.Recursive.DNSSEC {
		t.Fatalf("expected active local DNSSEC in recursive mode: %+v", st)
	}
	if a.encryptedInfo(config.Default(nil)) != nil {
		t.Fatal("no encrypted status unless chosen")
	}
}
