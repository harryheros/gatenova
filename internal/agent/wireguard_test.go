package agent

import (
	"strings"
	"testing"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

func TestParseWGDump(t *testing.T) {
	out := "cHJpdg==\tcHVi\t51820\toff\n" +
		"AAAA\t(none)\t198.51.100.7:40312\t10.66.0.2/32\t1765530000\t1048576\t2048\toff\n" +
		"BBBB\tcHNr\t(none)\t10.66.0.3/32,172.16.10.0/24\t0\t0\t0\t25\n"
	got := parseWGDump(out)
	if len(got) != 2 {
		t.Fatalf("peers = %+v", got)
	}
	if p := got[0]; p.PublicKey != "AAAA" || p.Endpoint != "198.51.100.7:40312" || p.Handshake != 1765530000 || p.RX != 1048576 || p.TX != 2048 {
		t.Errorf("peer 0 = %+v", p)
	}
	if p := got[1]; p.Endpoint != "" || p.Handshake != 0 {
		t.Errorf("peer 1 = %+v", p)
	}
	if parseWGDump("") != nil || parseWGDump("garbage") != nil {
		t.Error("garbage parsed")
	}
}

// networkd never updates an existing netdev, so a changed one (new VPN
// peer) is deleted and recreated; an unchanged one is left alone.
func TestChangedNetdevIsRecreated(t *testing.T) {
	a, d := newDry(t)
	old := &gen.Output{Components: map[string][]gen.File{"networkd": {
		{Path: "/run/systemd/network/10-gn-wg0.netdev", Content: "[NetDev]\nName=wg0\nKind=wireguard\n[WireGuardPeer]\nPublicKey=A\n"},
		{Path: "/run/systemd/network/10-gn-br-lan.netdev", Content: "[NetDev]\nName=br-lan\nKind=bridge\n"},
	}}}
	out := &gen.Output{Components: map[string][]gen.File{"networkd": {
		{Path: "/run/systemd/network/10-gn-wg0.netdev", Content: "[NetDev]\nName=wg0\nKind=wireguard\n[WireGuardPeer]\nPublicKey=B\n"},
		{Path: "/run/systemd/network/10-gn-br-lan.netdev", Content: "[NetDev]\nName=br-lan\nKind=bridge\n"},
	}}}
	d.Log = nil
	a.removeStaleNetdevs(old, out)
	log := strings.Join(d.Log, "\n")
	if !strings.Contains(log, "ip link del wg0") {
		t.Errorf("changed wg0 not recreated: %q", log)
	}
	if strings.Contains(log, "br-lan") {
		t.Errorf("unchanged bridge touched: %q", log)
	}
}

func TestKeyFilesGetTheirGroup(t *testing.T) {
	a, d := newDry(t)
	d.Log = nil
	if err := a.writeFile(gen.File{Path: "/run/systemd/network/10-gn-wg0.netdev", Content: "x", Mode: 0o640, Group: "systemd-network"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(d.Log, "\n"), "chgrp systemd-network /run/systemd/network/10-gn-wg0.netdev") {
		t.Errorf("log = %q", d.Log)
	}
}

func TestExposureListsWireGuard(t *testing.T) {
	a, _ := newDry(t)
	priv, _, _ := config.GenerateWGKey()
	a.running.WireGuard = config.WireGuard{Enabled: true, ListenPort: 51999, PrivateKey: priv, Address: "10.66.0.1/24", Role: config.RoleTrusted}
	ex := a.Exposure()
	found := false
	for _, r := range ex.WANRules {
		if r.ID == "wireguard" && r.Port == "51999" && r.Protocol == "udp" && r.Destination == "self" {
			found = true
		}
	}
	if !found {
		t.Errorf("WireGuard port missing from exposure: %+v", ex.WANRules)
	}
}
