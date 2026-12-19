package config

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// WGID is the interface id of the WireGuard tunnel in firewall rules and
// management settings; WGIfName is its interface name.
const (
	WGID     = "wg"
	WGIfName = "wg0"

	PeerDevice = "device" // a phone or laptop dialing in
	PeerSite   = "site"   // another router with networks behind it
)

// WireGuard is the router's VPN: remote devices dial in, and other sites
// connect their networks. The tunnel behaves like a LAN with a role.
type WireGuard struct {
	Enabled    bool   `json:"enabled"`
	ListenPort int    `json:"listen_port"`
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"` // derived from PrivateKey by Normalize
	Address    string `json:"address"`    // router's tunnel address, e.g. 10.66.0.1/24
	Role       string `json:"role"`       // trusted | custom
	// Endpoint is the name or address devices dial; empty means the active
	// WAN's address. Used only to build device configs.
	Endpoint string   `json:"endpoint"`
	Peers    []WGPeer `json:"peers"`
}

type WGPeer struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Enabled      bool   `json:"enabled"`
	Kind         string `json:"kind"`
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key"`
	// Address is the peer's own tunnel address (/32). Required for devices.
	Address string `json:"address"`
	// Networks are routed to a site through the tunnel.
	Networks []string `json:"networks"`
	// Endpoint (host:port) makes the router dial the peer; sites only.
	Endpoint  string `json:"endpoint"`
	Keepalive int    `json:"keepalive"`
	// FullTunnel records whether the device sends all its traffic through
	// the router; it only shapes the device's config.
	FullTunnel bool `json:"full_tunnel"`
}

// GenerateWGKey returns a new clamped X25519 private key and its public
// key, base64 encoded as WireGuard expects.
func GenerateWGKey() (priv, pub string, err error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	b[0] &= 248
	b[31] = b[31]&127 | 64
	priv = base64.StdEncoding.EncodeToString(b[:])
	pub, err = WGPublicKey(priv)
	return priv, pub, err
}

// GenerateWGPSK returns a random preshared key.
func GenerateWGPSK() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b[:]), nil
}

// WGPublicKey derives the public key of a base64 private key.
func WGPublicKey(priv string) (string, error) {
	raw, err := decodeKey(priv)
	if err != nil {
		return "", err
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

func decodeKey(s string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("not a WireGuard key")
	}
	return raw, nil
}

func (w *WireGuard) normalize() {
	if w.ListenPort == 0 {
		w.ListenPort = 51820
	}
	if w.Address == "" {
		w.Address = "10.66.0.1/24"
	}
	if w.Role == "" {
		w.Role = RoleTrusted
	}
	w.PublicKey, _ = WGPublicKey(w.PrivateKey)
	if w.Peers == nil {
		w.Peers = []WGPeer{}
	}
	for i := range w.Peers {
		if w.Peers[i].Networks == nil {
			w.Peers[i].Networks = []string{}
		}
	}
}

// Prefix is the tunnel subnet with the router's address.
func (w *WireGuard) Prefix() netip.Prefix {
	p, _ := netip.ParsePrefix(w.Address)
	return p
}

func (c *Config) validateWireGuard(v *validator) {
	w := &c.WireGuard
	if !w.Enabled {
		return
	}
	const p = "wireguard"
	var routerPub string
	if pub, err := WGPublicKey(w.PrivateKey); err != nil {
		v.add(p+".private_key", "Invalid private key")
	} else {
		routerPub = pub
	}
	if w.ListenPort < 1 || w.ListenPort > 65535 {
		v.add(p+".listen_port", "Port must be between 1 and 65535")
	}
	switch w.Role {
	case RoleTrusted, RoleCustom:
	default:
		v.add(p+".role", "Access must be trusted or custom")
	}
	if w.Endpoint != "" && !validHost(w.Endpoint) {
		v.add(p+".endpoint", "Enter a host name or IP address, without a port")
	}

	var taken []netip.Prefix // LAN subnets, then the tunnel, then sites
	for i := range c.LANs {
		if lp, err := netip.ParsePrefix(c.LANs[i].Address); err == nil {
			taken = append(taken, lp.Masked())
		}
	}
	tun, err := netip.ParsePrefix(w.Address)
	if err != nil || !tun.Addr().Is4() || tun.Bits() < 16 || tun.Bits() > 30 || tun.Addr() == tun.Masked().Addr() || tun.Addr() == broadcast4(tun) {
		v.add(p+".address", "Enter the router's tunnel address with prefix, e.g. 10.66.0.1/24")
		tun = netip.Prefix{}
	} else {
		for _, t := range taken {
			if t.Overlaps(tun.Masked()) {
				v.add(p+".address", "Overlaps a LAN subnet")
				break
			}
		}
		taken = append(taken, tun.Masked())
	}

	ids := map[string]bool{}
	keys := map[string]bool{}
	addrs := map[netip.Addr]bool{}
	for i := range w.Peers {
		pr := &w.Peers[i]
		pp := fmt.Sprintf("%s.peers[%d]", p, i)
		if !reObjID.MatchString(pr.ID) || ids[pr.ID] {
			v.add(pp+".id", "Missing or duplicate peer ID")
		}
		ids[pr.ID] = true
		if strings.TrimSpace(pr.Name) == "" {
			v.add(pp+".name", "Name is required")
		}
		switch {
		case func() bool { _, err := decodeKey(pr.PublicKey); return err != nil }():
			v.add(pp+".public_key", "Invalid public key")
		case keys[pr.PublicKey]:
			v.add(pp+".public_key", "Another peer already uses this key")
		case pr.PublicKey == routerPub:
			v.add(pp+".public_key", "This is the router's own key")
		}
		keys[pr.PublicKey] = true
		if pr.PresharedKey != "" {
			if _, err := decodeKey(pr.PresharedKey); err != nil {
				v.add(pp+".preshared_key", "Invalid preshared key")
			}
		}
		if pr.Kind != PeerDevice && pr.Kind != PeerSite {
			v.add(pp+".kind", "Kind must be device or site")
		}
		if pr.Address == "" {
			if pr.Kind == PeerDevice {
				v.add(pp+".address", "Each device needs a tunnel address")
			}
		} else if a, err := netip.ParsePrefix(pr.Address); err != nil || !a.Addr().Is4() || a.Bits() != 32 {
			v.add(pp+".address", "Enter one address with /32, e.g. 10.66.0.2/32")
		} else if tun.IsValid() && (!tun.Masked().Contains(a.Addr()) || a.Addr() == tun.Addr() || a.Addr() == tun.Masked().Addr() || a.Addr() == broadcast4(tun)) {
			v.add(pp+".address", "Address must be a free host inside %s", tun.Masked())
		} else if addrs[a.Addr()] {
			v.add(pp+".address", "Another peer already uses this address")
		} else {
			addrs[a.Addr()] = true
		}
		if pr.Kind == PeerSite && len(pr.Networks) == 0 {
			v.add(pp+".networks", "Add the networks behind this site")
		}
		hasDefaultExit := false
		for j, n := range pr.Networks {
			np, err := netip.ParsePrefix(n)
			if err == nil && np.Addr().Is4() && np.Bits() == 0 && np == np.Masked() && pr.Kind == PeerSite {
				// 0.0.0.0/0 turns this site peer into an outbound VPN exit
				// gateway for Policy-Based Routing (installed into its own
				// routing table, never the main table).
				if hasDefaultExit {
					v.add(fmt.Sprintf("%s.networks[%d]", pp, j), "Duplicate 0.0.0.0/0 exit network")
				}
				hasDefaultExit = true
				continue
			}
			if err != nil || !np.Addr().Is4() || np != np.Masked() || np.Bits() < 8 {
				v.add(fmt.Sprintf("%s.networks[%d]", pp, j), "Enter a network such as 172.16.10.0/24 or 0.0.0.0/0 for a VPN gateway")
				continue
			}
			for _, t := range taken {
				if t.Overlaps(np) {
					v.add(fmt.Sprintf("%s.networks[%d]", pp, j), "Overlaps a network the router already has")
					break
				}
			}
			taken = append(taken, np)
		}
		if pr.Endpoint != "" {
			host, port, err := net.SplitHostPort(pr.Endpoint)
			n, perr := strconv.Atoi(port)
			if err != nil || perr != nil || n < 1 || n > 65535 || !validHost(host) {
				v.add(pp+".endpoint", "Enter host:port, e.g. office.example.com:51820")
			}
		}
		if pr.Keepalive < 0 || pr.Keepalive > 3600 {
			v.add(pp+".keepalive", "Keepalive must be between 0 and 3600 seconds")
		}
	}
}

func validHost(h string) bool {
	if _, err := parsePlainAddr(h); err == nil {
		return true
	}
	return strings.Contains(h, ".") && reDomain.MatchString(h)
}
