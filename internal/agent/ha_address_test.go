package agent

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gatenova/internal/config"
)

func TestHARequiresLocalAddress(t *testing.T) {
	for _, tc := range []struct{ name, id string }{
		{"new LAN", "lab"}, {"renumber", "lan"}, {"duplicate", "lan"}, {"static conversion", "wan1"}, {"new WAN", "fiber"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := newDry(t)
			c := a.running
			c.HA = config.HA{Enabled: true, Role: config.HARoleStandby, SyncInterface: "lan", PeerAddress: "192.168.1.2", SharedSecret: "0123456789abcdef0123456789abcdef", VirtualIPs: []config.HAVirtualIP{{Interface: "lan", Address: "192.168.1.254/24"}}}
			c.Normalize()
			p := c.Clone()
			p.HA.Role = config.HARolePrimary
			p.HA.PeerAddress = "192.168.1.1"
			p.LANs[0].Address = "192.168.1.2/24"
			switch tc.name {
			case "new LAN":
				p.LANs = append(p.LANs, config.LAN{ID: "lab", Name: "Lab", Role: "trusted", Devices: []string{"eth2"}, Address: "10.11.0.1/24"})
			case "renumber":
				p.LANs[0].Address = "10.12.0.1/24"
			case "duplicate":
				p.LANs[0].Address = c.LANs[0].Address
			default:
				w := p.WANs[0]
				w.Type = config.WANStatic
				w.Static = &config.Static{Address: "10.15.1.1/24", Gateway: "10.15.1.254"}
				if tc.name == "new WAN" {
					w.ID = "fiber"
					w.Device = "eth2"
					p.WANs = append(p.WANs, w)
				} else {
					p.WANs[0] = w
					tc.id = w.ID
				}
			}
			p.Normalize()
			err := a.applyHASyncedConfig(haEnvelope{Role: p.HA.Role, Config: p})
			if err == nil || !strings.Contains(err.Error(), tc.id) || a.running != c || !strings.Contains(a.HAStatus().LastError, tc.id) {
				t.Fatalf("wanted visible refusal for %s, got %v", tc.id, err)
			}
		})
	}
}

func TestHAAddressWireCompatibility(t *testing.T) {
	a, _ := newDry(t)
	c := a.running
	c.HA = config.HA{Enabled: true, Role: config.HARoleStandby, SyncInterface: "lan", PeerAddress: "192.168.1.2", SharedSecret: "0123456789abcdef0123456789abcdef", VirtualIPs: []config.HAVirtualIP{{Interface: "lan", Address: "192.168.1.254/24"}}}
	c.Normalize()
	p := c.Clone()
	p.HA.Role = config.HARolePrimary
	p.HA.PeerAddress = "192.168.1.1"
	send := func(path string, env haEnvelope, want int) {
		t.Helper()
		raw, err := encryptHAEnvelope(c.HA.SharedSecret, env)
		if err != nil {
			t.Fatal(err)
		}
		rr := httptest.NewRecorder()
		a.haSyncHandler().ServeHTTP(rr, httptest.NewRequest("POST", "/ha/v1/"+path, bytes.NewReader(raw)))
		if rr.Code != want {
			t.Fatalf("%s: %d, want %d", path, rr.Code, want)
		}
	}
	send("heartbeat", a.localHAEnvelope(p, false), 200)
	if st := a.HAStatus(); st.InSync || st.LastError == "" {
		t.Fatalf("matching hashes masked duplicate: %+v", st)
	}
	old := a.localHAEnvelope(p, true)
	old.Addresses = nil
	send("sync", old, 422)
	p.LANs[0].Address = "192.168.1.2/24"
	old = a.localHAEnvelope(p, true)
	old.Addresses = nil
	send("sync", old, 200)
	send("sync-local", a.localHAEnvelope(p, true), 200)
	if st := a.HAStatus(); !st.InSync || st.LastError != "" {
		t.Fatalf("valid pair: %+v", st)
	}
}

func TestHAAllAddressNames(t *testing.T) {
	a, _ := newDry(t)
	p := a.running.Clone()
	p.LANs[0].Name = "Office"
	p.LANs = append(p.LANs, config.LAN{ID: "z1", Name: "Annex", Address: "10.8.0.1/24"})
	p.WANs[0].Type = config.WANStatic
	p.WANs[0].Static = &config.Static{Address: "10.9.0.1/24"}
	p.WANs[0].Name = "Fiber"
	p.HA.Role = config.HARolePrimary
	a.running.HA.Enabled = true
	a.running.HA.Role = config.HARoleStandby
	var first string
	for i := 0; i < 16; i++ {
		err := a.applyHASyncedConfig(a.localHAEnvelope(p, true))
		if err == nil {
			t.Fatal("missing addresses accepted")
		}
		s := err.Error()
		x, y, z := strings.Index(s, "Annex"), strings.Index(s, "Office"), strings.Index(s, "Fiber")
		if x < 0 || x >= y || y >= z || i > 0 && first != s {
			t.Fatalf("network order: %q", s)
		}
		first = s
	}
}

type rejectSync struct{ reason string }

func (r *rejectSync) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Body.Close()
	return &http.Response{StatusCode: 422, Body: io.NopCloser(strings.NewReader(r.reason))}, nil
}

func TestHARejectionWhileReachable(t *testing.T) {
	a, d := newDry(t)
	a.sys = liveDry{d}
	a.running.HA = config.HA{Enabled: true, Role: config.HARolePrimary, PeerAddress: "192.168.1.2", SyncPort: 9443, SharedSecret: "0123456789abcdef0123456789abcdef"}
	a.ha.peerReachable = true
	a.ha.vrrpState = "master"
	old := http.DefaultTransport
	r := &rejectSync{}
	http.DefaultTransport = r
	defer func() { http.DefaultTransport = old }()
	a.events.Clear()
	for _, reason := range []string{"Office", "Office", "Annex", "Annex"} {
		r.reason = reason
		st, err := a.PushHASync()
		if err == nil || !st.PeerReachable || st.LastError != reason || st.InSync {
			t.Errorf("sync refusal: %+v %v", st, err)
		}
		a.ha.mu.Lock()
		a.ha.peerReachable = true
		a.ha.lastError = ""
		a.ha.mu.Unlock()
		if a.HAStatus().LastError != reason {
			t.Error("heartbeat erased rejection")
		}
	}
	if n := len(a.events.List(20)); n != 2 {
		t.Errorf("got %d warnings", n)
	}
	if _, err := a.FailoverHA("admin"); err != nil {
		t.Fatal(err)
	}
	// Handing over also stops DHCP, in the background. Once this call is
	// back nothing writes to the test's directory anymore.
	a.syncHADHCP()
}

// Correcting only the standby host address need not change its policy
// hash. No second push is guaranteed when the hashes already match.
func TestHAAddressRecoveryWithoutPush(t *testing.T) {
	a, _ := newDry(t)
	c := a.running
	c.HA.Enabled = true
	c.HA.Role = config.HARolePrimary
	a.ha.peerReachable = true
	a.ha.syncError = "address conflict"
	peer := c.Clone()
	peer.HA.Role = config.HARoleStandby
	peer.LANs[0].Address = "192.168.1.2/24"
	env := a.localHAEnvelope(peer, false)
	a.ha.peerHash = env.ConfigHash
	a.ha.checkPeerAddresses(c, env)
	if st := a.HAStatus(); !st.InSync || st.LastError != "" {
		t.Fatalf("correction did not clear error: %+v", st)
	}
}
