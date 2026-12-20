package config

import (
	"fmt"
	"net/netip"
	"strings"
)

const (
	HARolePrimary     = "primary"
	HARoleStandby     = "standby"
	DefaultHAVRID     = 51
	DefaultHASyncPort = 9443
)

// HA configures Active/Standby High Availability using VRRP virtual IPs and
// authenticated, encrypted live configuration synchronization.
type HA struct {
	Enabled         bool          `json:"enabled"`
	Role            string        `json:"role"`              // "primary" | "standby"
	VirtualRouterID int           `json:"virtual_router_id"` // 1..255
	Priority        int           `json:"priority"`          // 1..254
	Preempt         bool          `json:"preempt"`
	SyncInterface   string        `json:"sync_interface"` // LAN ID carrying heartbeat and sync
	PeerAddress     string        `json:"peer_address"`   // IPv4 address of peer node on sync network
	SyncPort        int           `json:"sync_port"`      // TCP port for encrypted config sync
	SharedSecret    string        `json:"shared_secret"`  // cluster authentication and encryption key
	VirtualIPs      []HAVirtualIP `json:"virtual_ips"`
}

// HAVirtualIP is one floating IPv4 address managed by VRRP.
type HAVirtualIP struct {
	Interface string `json:"interface"` // LAN ID or static WAN ID
	Address   string `json:"address"`   // IPv4 address with prefix, e.g. 192.168.1.254/24
}

func (h *HA) normalize() {
	h.Role = strings.ToLower(strings.TrimSpace(h.Role))
	if h.Role == "" {
		h.Role = HARolePrimary
	}
	if h.VirtualRouterID == 0 {
		h.VirtualRouterID = DefaultHAVRID
	}
	if h.Priority == 0 {
		if h.Role == HARoleStandby {
			h.Priority = 80
		} else {
			h.Priority = 120
		}
	}
	if h.SyncPort == 0 {
		h.SyncPort = DefaultHASyncPort
	}
	h.SyncInterface = strings.TrimSpace(h.SyncInterface)
	h.PeerAddress = strings.TrimSpace(h.PeerAddress)
	h.SharedSecret = strings.TrimSpace(h.SharedSecret)
	if h.VirtualIPs == nil {
		h.VirtualIPs = []HAVirtualIP{}
	}
	for i := range h.VirtualIPs {
		h.VirtualIPs[i].Interface = strings.TrimSpace(h.VirtualIPs[i].Interface)
		h.VirtualIPs[i].Address = strings.TrimSpace(h.VirtualIPs[i].Address)
	}
}

func (c *Config) validateHA(v *validator) {
	h := &c.HA
	if !h.Enabled {
		return
	}
	switch h.Role {
	case HARolePrimary, HARoleStandby:
	default:
		v.add("ha.role", "Role must be primary or standby")
	}
	if h.VirtualRouterID < 1 || h.VirtualRouterID > 255 {
		v.add("ha.virtual_router_id", "Virtual router ID must be between 1 and 255")
	}
	if h.Priority < 1 || h.Priority > 254 {
		v.add("ha.priority", "Priority must be between 1 and 254")
	}
	if h.SyncPort < 1024 || h.SyncPort > 65535 {
		v.add("ha.sync_port", "Sync port must be between 1024 and 65535")
	} else {
		if h.SyncPort == c.Management.HTTPSPort {
			v.add("ha.sync_port", "Sync port cannot match the web interface HTTPS port")
		}
		if c.Management.SSH.Enabled && h.SyncPort == c.Management.SSH.Port {
			v.add("ha.sync_port", "Sync port cannot match the SSH port")
		}
		if h.SyncPort == UPnPHTTPPort {
			v.add("ha.sync_port", "Port %d is reserved for UPnP", UPnPHTTPPort)
		}
	}
	if len(h.SharedSecret) < 16 {
		v.add("ha.shared_secret", "Shared secret must be at least 16 characters")
	} else if strings.ContainsAny(h.SharedSecret, "\r\n\x00") {
		v.add("ha.shared_secret", "Shared secret cannot contain line breaks")
	}

	syncLAN := c.FindLAN(h.SyncInterface)
	var peerAddr netip.Addr
	if syncLAN == nil {
		v.add("ha.sync_interface", "Choose an existing LAN for cluster heartbeat and sync")
	} else if lp, err := netip.ParsePrefix(syncLAN.Address); err == nil && lp.Addr().Is4() {
		a, aerr := parsePlainAddr(h.PeerAddress)
		switch {
		case aerr != nil || !a.Is4():
			v.add("ha.peer_address", "Enter a valid IPv4 peer address")
		case !lp.Masked().Contains(a) || a == lp.Masked().Addr() || a == broadcast4(lp):
			v.add("ha.peer_address", "Peer address must be a valid host inside %s", lp.Masked())
		case a == lp.Addr():
			v.add("ha.peer_address", "Peer address cannot be this node's own address")
		case !v.saved && dhcpUses(syncLAN, a) != "": // since 1.2.0
			v.add("ha.peer_address", "Peer address is %s on %s", dhcpUses(syncLAN, a), syncLAN.Name)
		default:
			peerAddr = a
		}
	}

	if len(h.VirtualIPs) == 0 {
		v.add("ha.virtual_ips", "Add at least one virtual IP address")
	}
	seenVIP := map[netip.Addr]bool{}
	for i, vip := range h.VirtualIPs {
		p := fmt.Sprintf("ha.virtual_ips[%d]", i)
		var targetPfx netip.Prefix
		var vipLAN *LAN
		if l := c.FindLAN(vip.Interface); l != nil {
			vipLAN = l
			targetPfx, _ = netip.ParsePrefix(l.Address)
		} else if w := c.FindWAN(vip.Interface); w != nil && w.Enabled && w.Type == WANStatic && w.Static != nil {
			targetPfx, _ = netip.ParsePrefix(w.Static.Address)
		} else {
			v.add(p+".interface", "Choose a LAN or an enabled static WAN")
			continue
		}
		vp, err := netip.ParsePrefix(vip.Address)
		switch {
		case err != nil || !vp.Addr().Is4() || vp.Addr().Zone() != "":
			v.add(p+".address", "Enter an IPv4 address with prefix, e.g. 192.168.1.254/24")
		case vp.Bits() != targetPfx.Bits():
			v.add(p+".address", "Prefix length must match the interface subnet (/%d)", targetPfx.Bits())
		case !targetPfx.Masked().Contains(vp.Addr()) || vp.Addr() == targetPfx.Masked().Addr() || vp.Addr() == broadcast4(targetPfx):
			v.add(p+".address", "Virtual IP must be a valid host inside %s", targetPfx.Masked())
		case vp.Addr() == targetPfx.Addr():
			v.add(p+".address", "Virtual IP cannot match this node's own interface address")
		case peerAddr.IsValid() && vp.Addr() == peerAddr:
			v.add(p+".address", "Virtual IP cannot match the peer address")
		case seenVIP[vp.Addr()]:
			v.add(p+".address", "Duplicate virtual IP address")
		case !v.saved && vipLAN != nil && dhcpUses(vipLAN, vp.Addr()) != "": // since 1.2.0
			v.add(p+".address", "Virtual IP is %s on %s", dhcpUses(vipLAN, vp.Addr()), vipLAN.Name)
		default:
			seenVIP[vp.Addr()] = true
		}
	}
}

// dhcpUses says how a LAN's DHCP server could hand out a: "in the DHCP
// range" or "a DHCP static lease", or "" when it cannot.
func dhcpUses(l *LAN, a netip.Addr) string {
	if !l.DHCP.Serves() {
		return ""
	}
	start, err1 := netip.ParseAddr(l.DHCP.Start)
	end, err2 := netip.ParseAddr(l.DHCP.End)
	if err1 == nil && err2 == nil && a.Compare(start) >= 0 && a.Compare(end) <= 0 {
		return "in the DHCP range"
	}
	for _, sl := range l.DHCP.StaticLeases {
		if ip, err := netip.ParseAddr(sl.IP); err == nil && ip == a {
			return "a DHCP static lease"
		}
	}
	return ""
}
