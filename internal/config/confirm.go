package config

import (
	"reflect"
	"slices"
)

// confirmSection evaluates the path an administrator could already be using.
// Diff calls it once per changed section, including for backup previews.
func confirmSection(a, b *Config, section string) bool {
	remote := a.WireGuard.Enabled && slices.Contains(a.Management.AllowLANs, WGID)
	switch section {
	case "system":
		return a.System.Hostname != b.System.Hostname || a.System.Domain != b.System.Domain
	case "wan":
		if len(a.WANs) != len(b.WANs) {
			return true
		}
		for i, x := range a.WANs {
			y := b.WANs[i]
			x.Name, x.QoS = y.Name, y.QoS
			if !reflect.DeepEqual(x, y) {
				return true
			}
		}
	case "lan":
		if len(a.LANs) != len(b.LANs) {
			return true
		}
		for i, x := range a.LANs {
			y := b.LANs[i]
			x.Name = y.Name
			if !reflect.DeepEqual(x, y) {
				return true
			}
		}
	case "rule", "alias":
		return true
	case "management":
		x, y := a.Management, b.Management
		return x.HTTPSPort != y.HTTPSPort || hasValueOutside(x.AllowLANs, y.AllowLANs) ||
			x.SSH.Enabled && (!y.SSH.Enabled || x.SSH.Port != y.SSH.Port || !x.SSH.KeysOnly && y.SSH.KeysOnly)
	case "ha":
		x, y := a.HA, b.HA
		x.SyncPort, x.SharedSecret = y.SyncPort, y.SharedSecret
		return (x.Enabled || y.Enabled) && !reflect.DeepEqual(x, y)
	case "route":
		// Static routes can divert replies to a routed management subnet.
		active := func(c *Config) map[string]string {
			m := make(map[string]string)
			for _, r := range c.Routes {
				if r.Enabled {
					m[r.Destination] = r.Gateway
				}
			}
			return m
		}
		return !reflect.DeepEqual(active(a), active(b))
	case "vpn":
		x, y := a.WireGuard, b.WireGuard
		return x.Enabled != y.Enabled || x.Enabled && (x.ListenPort != y.ListenPort || x.PrivateKey != y.PrivateKey || x.Address != y.Address)
	case "peer":
		if !a.WireGuard.Enabled {
			return false
		}
		old := make(map[string]WGPeer)
		for _, p := range a.WireGuard.Peers {
			if p.Enabled {
				old[p.ID] = p
			}
		}
		for _, p := range b.WireGuard.Peers {
			if !p.Enabled {
				continue
			}
			q, ok := old[p.ID]
			if !ok {
				if len(p.Networks) > 0 {
					return true
				}
				continue
			}
			delete(old, p.ID)
			q.Name, q.FullTunnel = p.Name, p.FullTunnel
			if !reflect.DeepEqual(q, p) {
				return true
			}
		}
		return len(old) > 0
	case "firewall_countries":
		// WAN guards run before a new WireGuard handshake reaches input.
		x, y := a.Firewall.Countries, b.Firewall.Countries
		if !remote || !y.Enabled {
			return false
		}
		if !x.Enabled || x.Mode != y.Mode {
			return true
		}
		if y.Mode == CountryAllow {
			return hasValueOutside(x.Codes, y.Codes)
		}
		return hasValueOutside(y.Codes, x.Codes)
	case "firewall_feeds":
		x, y := a.Firewall.ThreatFeeds, b.Firewall.ThreatFeeds
		return remote && y.Enabled && (!x.Enabled || y.Malware && !x.Malware || y.Scanners && !x.Scanners ||
			hasValueOutside(y.CustomLists, x.CustomLists) || hasValueOutside(x.AllowedIPs, y.AllowedIPs))
	case "forward":
		// DNAT precedes input. Reflection also matches local addresses other
		// than the receiving LAN's gateway.
		old := make(map[string]PortForward)
		for _, p := range a.PortForwards {
			old[p.ID] = p
		}
		for _, p := range b.PortForwards {
			q := old[p.ID]
			q.Name = p.Name
			if !p.Enabled || p == q {
				continue
			}
			wan := b.FindWAN(p.WAN)
			if p.WAN == "any" && len(b.EnabledWANs()) == 0 || p.WAN != "any" && (wan == nil || !wan.Enabled) {
				continue
			}
			lo, hi, ok := ParsePortRange(p.ExternalPort)
			hits := func(port int) bool { return ok && lo <= port && port <= hi }
			ssh := a.Management.SSH
			if remote && p.Protocol != "tcp" && hits(a.WireGuard.ListenPort) ||
				p.Reflection && p.Protocol != "udp" && (hits(a.Management.HTTPSPort) || ssh.Enabled && hits(ssh.Port)) {
				return true
			}
		}
	}
	return false
}

func hasValueOutside(before, after []string) bool {
	for _, v := range before {
		if !slices.Contains(after, v) {
			return true
		}
	}
	return false
}
