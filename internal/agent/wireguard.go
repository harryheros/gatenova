package agent

import (
	"strconv"
	"strings"
	"time"

	"gatenova/internal/config"
)

// WGPeerStatus is the live state of one tunnel peer.
type WGPeerStatus struct {
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint"`
	Handshake int64  `json:"handshake"` // unix seconds, 0 = never
	RX        uint64 `json:"rx"`
	TX        uint64 `json:"tx"`
}

type WGStatus struct {
	Enabled    bool           `json:"enabled"`
	PublicKey  string         `json:"public_key"`
	ListenPort int            `json:"listen_port"`
	Peers      []WGPeerStatus `json:"peers"`
}

// WireGuard reports the router's public key and each peer's last
// handshake and traffic.
func (a *Agent) WireGuard() WGStatus {
	a.mu.Lock()
	wg := a.running.WireGuard
	a.mu.Unlock()
	st := WGStatus{Enabled: wg.Enabled, ListenPort: wg.ListenPort, Peers: []WGPeerStatus{}}
	st.PublicKey, _ = config.WGPublicKey(wg.PrivateKey)
	if !wg.Enabled {
		return st
	}
	if a.sys.DryRun() {
		// Something to look at in development: the first peer is online.
		for i, p := range wg.Peers {
			if p.Enabled && i == 0 {
				st.Peers = append(st.Peers, WGPeerStatus{PublicKey: p.PublicKey, Endpoint: "198.51.100.7:40312",
					Handshake: time.Now().Add(-42 * time.Second).Unix(), RX: 3 << 20, TX: 48 << 20})
			}
		}
		return st
	}
	if out, err := a.sys.Run("wg", "show", config.WGIfName, "dump"); err == nil {
		if ps := parseWGDump(out); ps != nil {
			st.Peers = ps
		}
	}
	return st
}

// parseWGDump reads `wg show <if> dump`: one interface line, then one
// tab-separated line per peer.
func parseWGDump(out string) []WGPeerStatus {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 1 || len(strings.Split(lines[0], "\t")) != 4 {
		return nil
	}
	peers := []WGPeerStatus{}
	for _, l := range lines[1:] {
		f := strings.Split(l, "\t")
		if len(f) != 8 {
			continue
		}
		p := WGPeerStatus{PublicKey: f[0]}
		if f[2] != "(none)" {
			p.Endpoint = f[2]
		}
		p.Handshake, _ = strconv.ParseInt(f[4], 10, 64)
		p.RX, _ = strconv.ParseUint(f[5], 10, 64)
		p.TX, _ = strconv.ParseUint(f[6], 10, 64)
		peers = append(peers, p)
	}
	return peers
}

// WGKeys is a fresh key pair and preshared key for a new peer. Nothing is
// stored: the browser shows the private key once, inside the device config.
type WGKeys struct {
	PrivateKey   string `json:"private_key"`
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key"`
}

func NewWGKeys() (WGKeys, error) {
	priv, pub, err := config.GenerateWGKey()
	if err != nil {
		return WGKeys{}, err
	}
	psk, err := config.GenerateWGPSK()
	return WGKeys{PrivateKey: priv, PublicKey: pub, PresharedKey: psk}, err
}
