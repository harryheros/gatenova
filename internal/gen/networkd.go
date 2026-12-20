package gen

import (
	"fmt"
	"net/netip"
	"strings"

	"gatenova/internal/config"
)

// renderNetworkd writes systemd-networkd units for every WAN and LAN.
// IPv4 routes learned on a WAN go into that WAN's own routing table; the
// agent chooses which table unmarked traffic uses (see multiwan.go).
func renderNetworkd(c *config.Config) []File {
	var files []File
	add := func(name, content string) {
		files = append(files, File{Path: NetworkdDir + "/" + name, Content: content, Mode: 0o644})
	}
	v6wan := c.IPv6WAN()

	// IPTV: the TV VLAN rides on its line's port (see config.IPTV).
	tvDev, tvPort, tvCarried := c.IPTVDevice(), "", false
	if tvDev != "" {
		tvPort = c.FindWAN(c.IPTV.WAN).Device
	}
	withTV := func(u *unit, dev string) {
		if tvDev != "" && dev == tvPort {
			u.kv("VLAN", tvDev)
			tvCarried = true
		}
	}

	for i := range c.WANs {
		w := &c.WANs[i]
		if !w.Enabled {
			continue
		}
		table := TableBase + i + 1
		lower := w.LowerDevice()
		if tag := w.Tag(); tag > 0 {
			// A tagged line: the port only carries the tag, and the line
			// runs on its VLAN device, which takes the port's MAC address.
			port := &unit{}
			port.sec("Match").kv("Name", w.Device)
			port.sec("Link").kv("RequiredForOnline", "no")
			if w.MAC != "" {
				port.kv("MACAddress", w.MAC)
			}
			if w.MTU > 1500 && w.Type != config.WANPPPoE {
				port.kv("MTUBytes", fmt.Sprint(w.MTU)) // room for the line's larger packets
			}
			port.sec("Network").kv("LinkLocalAddressing", "no").kv("IPv6AcceptRA", "no").kv("DHCP", "no").
				kv("VLAN", lower)
			withTV(port, w.Device)
			add(fmt.Sprintf("10-gn-%s.network", w.Device), port.String())
			nd := &unit{}
			nd.sec("NetDev").kv("Name", lower).kv("Kind", "vlan")
			nd.sec("VLAN").kv("Id", fmt.Sprint(tag))
			add(fmt.Sprintf("10-gn-%s.netdev", lower), nd.String())
		}
		s := &unit{}
		s.sec("Match").kv("Name", lower)
		s.sec("Link").kv("RequiredForOnline", "no")
		switch w.Type {
		case config.WANPPPoE:
			// The Ethernet side only needs to be up; pppd does the rest.
			if w.MAC != "" && lower == w.Device {
				s.kv("MACAddress", w.MAC)
			}
			s.sec("Network").kv("LinkLocalAddressing", "no").kv("IPv6AcceptRA", "no").kv("DHCP", "no")
			withTV(s, lower)
			add(fmt.Sprintf("10-gn-%s.network", lower), s.String())
			// IPv6 over PPP: networkd runs DHCPv6-PD on the ppp link while
			// keeping the IPv4 address pppd configured.
			if v6wan == w {
				p := &unit{}
				p.sec("Match").kv("Name", w.IfName())
				p.sec("Link").kv("RequiredForOnline", "no")
				p.sec("Network").kv("KeepConfiguration", "yes").kv("LinkLocalAddressing", "ipv6").
					kv("IPv6AcceptRA", "yes").kv("DHCP", "ipv6")
				p.sec("DHCPv6").kv("PrefixDelegationHint", fmt.Sprintf("::/%d", w.IPv6.PrefixHint)).
					kv("WithoutRA", "solicit").kv("UseDNS", "yes")
				p.sec("IPv6AcceptRA").kv("UseDNS", "yes")
				add(fmt.Sprintf("20-gn-%s.network", w.IfName()), p.String())
			}

		case config.WANDHCP, config.WANStatic:
			if w.MTU > 0 {
				s.kv("MTUBytes", fmt.Sprint(w.MTU))
			}
			if w.MAC != "" && lower == w.Device {
				s.kv("MACAddress", w.MAC)
			}
			s.sec("Network")
			ipv6 := v6wan == w
			if w.Type == config.WANDHCP {
				if ipv6 {
					s.kv("DHCP", "yes")
				} else {
					s.kv("DHCP", "ipv4")
				}
			} else {
				s.kv("Address", w.Static.Address)
				for _, d := range w.Static.DNS {
					s.kv("DNS", d)
				}
				if ipv6 {
					s.kv("DHCP", "ipv6")
				}
			}
			if ipv6 {
				s.kv("LinkLocalAddressing", "ipv6").kv("IPv6AcceptRA", "yes")
			} else {
				s.kv("LinkLocalAddressing", "no").kv("IPv6AcceptRA", "no")
			}
			withTV(s, lower)
			if w.Type == config.WANDHCP {
				s.sec("DHCPv4").kv("RouteTable", fmt.Sprint(table)).kv("UseDNS", "yes").kv("SendRelease", "no")
			} else {
				s.sec("Route").kv("Gateway", w.Static.Gateway).kv("Table", fmt.Sprint(table)).kv("GatewayOnLink", "yes")
			}
			if ipv6 {
				s.sec("DHCPv6").kv("PrefixDelegationHint", fmt.Sprintf("::/%d", w.IPv6.PrefixHint)).
					kv("WithoutRA", "solicit").kv("UseDNS", "yes")
				s.sec("IPv6AcceptRA").kv("UseDNS", "yes")
			}
			add(fmt.Sprintf("10-gn-%s.network", lower), s.String())
		}
	}

	if tvDev != "" {
		if !tvCarried {
			// The line is disabled: its port carries only the TV VLAN.
			t := &unit{}
			t.sec("Match").kv("Name", tvPort)
			t.sec("Link").kv("RequiredForOnline", "no")
			t.sec("Network").kv("LinkLocalAddressing", "no").kv("IPv6AcceptRA", "no").kv("DHCP", "no").
				kv("ConfigureWithoutCarrier", "yes").kv("VLAN", tvDev)
			add(fmt.Sprintf("10-gn-%s.network", tvPort), t.String())
		}
		nd := &unit{}
		nd.sec("NetDev").kv("Name", tvDev).kv("Kind", "vlan")
		nd.sec("VLAN").kv("Id", fmt.Sprint(c.IPTV.VLAN))
		add(fmt.Sprintf("10-gn-%s.netdev", tvDev), nd.String())
		// A plain two-port bridge: no address, no snooping, so the set-top
		// box and the provider see each other as if on one cable.
		br := &unit{}
		br.sec("NetDev").kv("Name", config.IPTVBridge).kv("Kind", "bridge")
		br.sec("Bridge").kv("STP", "no").kv("MulticastSnooping", "no")
		add(fmt.Sprintf("10-gn-%s.netdev", config.IPTVBridge), br.String())
		for _, d := range []string{tvDev, c.IPTV.Port} {
			m := &unit{}
			m.sec("Match").kv("Name", d)
			m.sec("Link").kv("RequiredForOnline", "no")
			m.sec("Network").kv("Bridge", config.IPTVBridge)
			add(fmt.Sprintf("10-gn-%s.network", d), m.String())
		}
		b := &unit{}
		b.sec("Match").kv("Name", config.IPTVBridge)
		b.sec("Link").kv("RequiredForOnline", "no")
		b.sec("Network").kv("LinkLocalAddressing", "no").kv("IPv6AcceptRA", "no").kv("DHCP", "no").
			kv("ConfigureWithoutCarrier", "yes")
		add(fmt.Sprintf("30-gn-%s.network", config.IPTVBridge), b.String())
	}

	// VLANs ride on the interface that already carries their port: the
	// bridge it belongs to, the port itself when it is a one-port LAN, or a
	// bare carrier unit for a port that has only tagged networks.
	carrier := map[string]string{} // port -> interface name
	for i := range c.LANs {
		for _, d := range c.LANs[i].Devices {
			carrier[d] = c.LANs[i].IfName()
		}
	}
	vlansOn := map[string][]string{} // carrier interface -> VLAN interfaces
	var trunks []string
	for i := range c.LANs {
		l := &c.LANs[i]
		if l.VLAN == 0 {
			continue
		}
		on, ok := carrier[l.Parent]
		if !ok {
			on = l.Parent
			if _, seen := vlansOn[on]; !seen {
				trunks = append(trunks, on)
			}
		}
		vlansOn[on] = append(vlansOn[on], l.IfName())
		nd := &unit{}
		nd.sec("NetDev").kv("Name", l.IfName()).kv("Kind", "vlan")
		nd.sec("VLAN").kv("Id", fmt.Sprint(l.VLAN))
		add(fmt.Sprintf("10-gn-%s.netdev", l.IfName()), nd.String())
	}
	for _, d := range trunks {
		t := &unit{}
		t.sec("Match").kv("Name", d)
		t.sec("Link").kv("RequiredForOnline", "no")
		t.sec("Network").kv("LinkLocalAddressing", "no").kv("IPv6AcceptRA", "no").kv("DHCP", "no").
			kv("ConfigureWithoutCarrier", "yes")
		for _, v := range vlansOn[d] {
			t.kv("VLAN", v)
		}
		add(fmt.Sprintf("10-gn-%s.network", d), t.String())
	}

	for i := range c.LANs {
		l := &c.LANs[i]
		ifname := l.IfName()
		if len(l.Devices) > 1 {
			nd := &unit{}
			nd.sec("NetDev").kv("Name", ifname).kv("Kind", "bridge")
			nd.sec("Bridge").kv("STP", "no")
			add(fmt.Sprintf("10-gn-%s.netdev", ifname), nd.String())
			for _, d := range l.Devices {
				m := &unit{}
				m.sec("Match").kv("Name", d)
				m.sec("Link").kv("RequiredForOnline", "no")
				m.sec("Network").kv("Bridge", ifname)
				add(fmt.Sprintf("10-gn-%s.network", d), m.String())
			}
		}
		s := &unit{}
		s.sec("Match").kv("Name", ifname)
		s.sec("Link").kv("RequiredForOnline", "no")
		s.sec("Network").kv("Address", l.Address).kv("ConfigureWithoutCarrier", "yes").
			kv("IgnoreCarrierLoss", "yes").kv("IPv6AcceptRA", "no").kv("DHCP", "no")
		for _, v := range vlansOn[ifname] {
			s.kv("VLAN", v)
		}
		ipv6 := l.IPv6.Enabled && v6wan != nil
		if ipv6 {
			s.kv("LinkLocalAddressing", "ipv6").kv("IPv6SendRA", "yes").kv("DHCPPrefixDelegation", "yes")
			s.sec("DHCPPrefixDelegation").kv("UplinkInterface", v6wan.IfName()).
				kv("SubnetId", fmt.Sprintf("0x%x", l.IPv6.SubnetID)).kv("Announce", "yes")
			// Advertise the router as DNS server, or the LAN's own IPv6 ones;
			// none when the LAN lists only IPv4 servers, so devices do not
			// go around them to the router over IPv6.
			ra := s.sec("IPv6SendRA")
			if _, v6 := l.DHCP.DNSServers(); len(l.DHCP.DNS) == 0 {
				ra.kv("EmitDNS", "yes").kv("DNS", "_link_local")
			} else if len(v6) > 0 {
				ra.kv("EmitDNS", "yes").kv("DNS", strings.Join(v6, " "))
			} else {
				ra.kv("EmitDNS", "no")
			}
			ra.kv("EmitDomains", "yes").kv("Domains", c.System.Domain)
		} else {
			s.kv("LinkLocalAddressing", "no")
		}
		staticRoutes(c, s, lanPrefix(l))
		add(fmt.Sprintf("30-gn-%s.network", ifname), s.String())
	}

	if wg := &c.WireGuard; wg.Enabled {
		nd := &unit{}
		nd.sec("NetDev").kv("Name", config.WGIfName).kv("Kind", "wireguard")
		// Routes to every peer's allowed networks go into the main table,
		// which policy routing consults first for non-default routes.
		nd.sec("WireGuard").kv("PrivateKey", wg.PrivateKey).kv("ListenPort", fmt.Sprint(wg.ListenPort)).kv("RouteTable", "main")
		for _, p := range wg.Peers {
			if !p.Enabled {
				continue
			}
			nd.sec("WireGuardPeer").kv("PublicKey", p.PublicKey)
			if p.PresharedKey != "" {
				nd.kv("PresharedKey", p.PresharedKey)
			}
			var allowed []string
			if p.Address != "" {
				allowed = append(allowed, p.Address)
			}
			isExit := false
			for _, net := range p.Networks {
				if net == "0.0.0.0/0" {
					isExit = true
				}
			}
			allowed = append(allowed, p.Networks...)
			nd.kv("AllowedIPs", strings.Join(allowed, ","))
			if isExit {
				// Keep 0.0.0.0/0 out of the main table; Policy-Based Routing
				// selects table WGPolicyTable via fwmark WGPolicyMark.
				nd.kv("RouteTable", fmt.Sprint(WGPolicyTable))
			}
			if p.Endpoint != "" {
				nd.kv("Endpoint", p.Endpoint)
			}
			if p.Keepalive > 0 {
				nd.kv("PersistentKeepalive", fmt.Sprint(p.Keepalive))
			}
		}
		// Keys: readable by root and systemd-networkd only.
		files = append(files, File{Path: NetworkdDir + "/10-gn-" + config.WGIfName + ".netdev", Content: nd.String(), Mode: 0o640, Group: "systemd-network"})
		n := &unit{}
		n.sec("Match").kv("Name", config.WGIfName)
		n.sec("Link").kv("RequiredForOnline", "no")
		n.sec("Network").kv("Address", wg.Address).kv("LinkLocalAddressing", "no").kv("IPv6AcceptRA", "no").kv("DHCP", "no")
		staticRoutes(c, n, wg.Prefix())
		add("30-gn-"+config.WGIfName+".network", n.String())
	}
	return files
}

// staticRoutes adds the routes whose gateway sits on network p.
func staticRoutes(c *config.Config, u *unit, p netip.Prefix) {
	for _, r := range c.Routes {
		gw, err := netip.ParseAddr(r.Gateway)
		if r.Enabled && err == nil && p.Masked().Contains(gw) {
			u.sec("Route").kv("Destination", r.Destination).kv("Gateway", r.Gateway)
		}
	}
}

// unit is a tiny INI writer for systemd unit files.
type unit struct{ b strings.Builder }

func (u *unit) sec(name string) *unit {
	if u.b.Len() > 0 {
		u.b.WriteByte('\n')
	}
	fmt.Fprintf(&u.b, "[%s]\n", name)
	return u
}

func (u *unit) kv(k, v string) *unit {
	fmt.Fprintf(&u.b, "%s=%s\n", k, v)
	return u
}

func (u *unit) String() string {
	return "# Generated by GateNova. Do not edit.\n" + u.b.String()
}
