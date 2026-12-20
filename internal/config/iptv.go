package config

import "fmt"

// IPTV hands the provider's TV service to a port of its own. The TV VLAN on
// the line's port and the set-top box's port are bridged: GateNova gives
// the bridge no address, and its firewall and NAT never handle the traffic
// between the two (a bridge rule only drops the copies a Linux bridge hands
// its host), so the set-top box talks to the provider as if it were on the
// modem.
type IPTV struct {
	Enabled bool   `json:"enabled"`
	WAN     string `json:"wan,omitempty"`  // the line whose port carries the TV VLAN
	VLAN    int    `json:"vlan,omitempty"` // the provider's TV VLAN tag
	Port    string `json:"port,omitempty"` // the port the set-top box plugs into
}

// IPTVBridge joins the TV VLAN and the set-top box's port.
const IPTVBridge = "iptv0"

// IPTVDevice is the TV VLAN's interface on the line's port, or "" while
// IPTV is off.
func (c *Config) IPTVDevice() string {
	w := c.FindWAN(c.IPTV.WAN)
	if !c.IPTV.Enabled || w == nil || c.IPTV.VLAN < 1 || c.IPTV.VLAN > 4094 {
		return ""
	}
	return fmt.Sprintf("%s.%d", w.Device, c.IPTV.VLAN)
}

func (c *Config) validateIPTV(v *validator) {
	t := &c.IPTV
	if !t.Enabled {
		return
	}
	w := c.FindWAN(t.WAN)
	switch {
	case t.WAN == "":
		v.add("iptv.wan", "Choose the line that carries IPTV")
	case w == nil:
		v.add("iptv.wan", "Unknown WAN %s", t.WAN)
	case w.Tag() == 0 && w.Type != WANPPPoE && w.MTU > 0 && w.MTU < 1500:
		// The TV VLAN can carry no larger packets than its port.
		v.add("iptv.wan", "%s's MTU is below 1500, too small for the TV VLAN on the same port", w.Name)
	}
	switch {
	case t.VLAN < 1 || t.VLAN > 4094:
		v.add("iptv.vlan", "Enter the provider's TV VLAN (1–4094)")
	case w != nil && w.Tag() == t.VLAN:
		v.add("iptv.vlan", "%s already uses VLAN %d", w.Name, t.VLAN)
	case w != nil && len(c.IPTVDevice()) > 15:
		v.add("iptv.vlan", "Interface name with VLAN tag exceeds 15 characters")
	}
	if t.Port == "" {
		v.add("iptv.port", "Choose the port for the set-top box")
		return
	}
	if !reIfName.MatchString(t.Port) {
		v.add("iptv.port", "Invalid interface name")
		return
	}
	if t.Port == IPTVBridge || t.Port == c.IPTVDevice() || t.Port == WGIfName {
		v.add("iptv.port", "Choose a network port, not an interface GateNova creates")
		return
	}
	for i := range c.WANs {
		w := &c.WANs[i]
		if w.Device == t.Port || w.LowerDevice() == t.Port || w.IfName() == t.Port {
			v.add("iptv.port", "This port is used by %s", w.Name)
			return
		}
	}
	for i := range c.LANs {
		l := &c.LANs[i]
		if l.IfName() == t.Port {
			v.add("iptv.port", "This port is used by %s", l.Name)
			return
		}
		for _, d := range l.Devices {
			if d == t.Port {
				v.add("iptv.port", "This port is used by %s", l.Name)
				return
			}
		}
		if l.VLAN > 0 && l.Parent == t.Port {
			v.add("iptv.port", "This port carries %s", l.Name)
			return
		}
	}
}
