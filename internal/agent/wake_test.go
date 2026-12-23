package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"gatenova/internal/config"
)

func TestMagicPacket(t *testing.T) {
	hw, _ := net.ParseMAC("aa:bb:cc:00:00:60")
	p := magicPacket(hw)
	if len(p) != 102 {
		t.Fatalf("%d bytes, want 102", len(p))
	}
	if !bytes.Equal(p[:6], bytes.Repeat([]byte{0xff}, 6)) {
		t.Errorf("starts % x", p[:6])
	}
	for i := range 16 {
		if !bytes.Equal(p[6+6*i:12+6*i], hw) {
			t.Fatalf("copy %d is % x", i, p[6+6*i:12+6*i])
		}
	}
}

func TestLANBroadcast(t *testing.T) {
	for addr, want := range map[string]string{
		"192.168.1.1/24":  "192.168.1.255",
		"10.0.0.1/16":     "10.0.255.255",
		"172.16.5.130/25": "172.16.5.255",
		"192.168.9.1/31":  "255.255.255.255",
	} {
		got, err := lanBroadcast(addr)
		if err != nil || got.String() != want {
			t.Errorf("%s: %v %v, want %s", addr, got, err, want)
		}
	}
	if _, err := lanBroadcast("fd00::1/64"); err == nil {
		t.Error("an IPv6 prefix has no broadcast address")
	}
}

type wakeSent struct {
	ifname string
	dst    netip.AddrPort
	pkt    []byte
}

// wakeAgent has the default LAN and a VLAN for visitors with a NAS on a
// fixed address; packets are recorded, not sent.
func wakeAgent(t *testing.T) (*Agent, *[]wakeSent) {
	t.Helper()
	a, _ := pausedAgent(t)
	a.running.LANs = append(a.running.LANs, config.LAN{ID: "guest", Name: "Visitors", VLAN: 30, Parent: "eth1", Address: "192.168.30.1/24",
		DHCP: config.DHCP{Enabled: true, StaticLeases: []config.StaticLease{{MAC: "AA:BB:CC:00:00:70", IP: "192.168.30.20", Name: "nas"}}}})
	got := &[]wakeSent{}
	a.wake = func(ifname string, dst netip.AddrPort, pkt []byte) error {
		*got = append(*got, wakeSent{ifname, dst, slices.Clone(pkt)})
		return nil
	}
	return a, got
}

// The packet goes out on the device's own network, to that network's
// broadcast address and the discard port, as every Wake-on-LAN tool sends it.
func TestWakeDevice(t *testing.T) {
	a, got := wakeAgent(t)
	nas, _ := net.ParseMAC("aa:bb:cc:00:00:70")
	if _, err := a.WakeDevice(WakeRequest{MAC: "aa-bb-cc-00-00-70"}, "admin"); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 || (*got)[0].ifname != "vl-guest" || (*got)[0].dst.String() != "192.168.30.255:9" || !bytes.Equal((*got)[0].pkt, magicPacket(nas)) {
		t.Fatalf("sent %+v", *got)
	}
	if !slices.ContainsFunc(a.events.List(10), func(e Event) bool { return e.Text == "Wake-up sent to nas on Visitors by admin" }) {
		t.Errorf("events %+v", a.events.List(10))
	}

	// A device GateNova has not seen goes out on the network asked for.
	*got = nil
	lan := &a.running.LANs[0]
	if _, err := a.WakeDevice(WakeRequest{MAC: "AA:BB:CC:00:00:99", LAN: lan.ID}, ""); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 || (*got)[0].ifname != lan.IfName() || (*got)[0].dst.String() != "192.168.1.255:9" {
		t.Fatalf("sent %+v", *got)
	}

	*got = nil
	for _, tc := range []struct {
		req  WakeRequest
		want string
	}{
		{WakeRequest{MAC: "AA:BB:CC:00:00:99"}, "network"},
		{WakeRequest{MAC: "not a mac", LAN: "lan"}, "MAC"},
		{WakeRequest{MAC: "ff:ff:ff:ff:ff:ff", LAN: "lan"}, "MAC"},
		{WakeRequest{MAC: "01:00:5e:00:00:fb", LAN: "lan"}, "MAC"},
		{WakeRequest{MAC: "aa:bb:cc:00:00:70", LAN: "wifi"}, "network"},
	} {
		if _, err := a.WakeDevice(tc.req, ""); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v, want an error about the %s", tc.req, err, tc.want)
		}
	}
	if len(*got) != 0 {
		t.Errorf("sent %+v for bad requests", *got)
	}

	a.wake = func(string, netip.AddrPort, []byte) error { return errors.New("network is down") }
	if _, err := a.WakeDevice(WakeRequest{MAC: "aa:bb:cc:00:00:70"}, ""); err == nil || !strings.Contains(err.Error(), "network is down") {
		t.Errorf("send failure: %v", err)
	}
}

func TestWakeEndpoint(t *testing.T) {
	a, got := wakeAgent(t)
	h := a.Handler()
	post := func(body string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/devices/wake", strings.NewReader(body)))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	if code, _ := post(`{"mac":`); code != 400 {
		t.Errorf("bad body: %d", code)
	}
	if code, _ := post(`{"mac":"aa:bb:cc:00:00:99"}`); code != 400 {
		t.Errorf("unknown device, no network: %d", code)
	}
	if code, out := post(`{"mac":"aa:bb:cc:00:00:70"}`); code != 200 || out["ok"] != true || out["lan"] != "guest" {
		t.Errorf("wake: %d %v", code, out)
	}
	if len(*got) != 1 {
		t.Errorf("sent %d packets", len(*got))
	}
}

// The real sender, over the loopback interface: three copies arrive.
func TestSendWake(t *testing.T) {
	l, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	hw, _ := net.ParseMAC("aa:bb:cc:00:00:60")
	dst := l.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := sendWake("lo", dst, magicPacket(hw)); errors.Is(err, syscall.EPERM) {
		t.Skip("binding to an interface needs CAP_NET_RAW here")
	} else if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 200)
	for i := range 3 {
		_ = l.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := l.ReadFrom(buf)
		if err != nil || !bytes.Equal(buf[:n], magicPacket(hw)) {
			t.Fatalf("copy %d: %d bytes, %v", i, n, err)
		}
	}
}
