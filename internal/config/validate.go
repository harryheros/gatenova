package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // zone names are checked against the embedded database
)

// parsePlainAddr parses an IP address without an IPv6 zone identifier.
// Zone IDs can carry arbitrary characters (including newlines) that would
// inject directives into generated configuration files.
func parsePlainAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid IP address")
	}
	return a, nil
}

// broadcast4 returns the broadcast address for an IPv4 prefix.
func broadcast4(pfx netip.Prefix) netip.Addr {
	b := pfx.Masked().Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	if pfx.Bits() < 32 {
		v |= uint32(0xffffffff) >> uint(pfx.Bits())
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// validEthernetMAC accepts a non-zero unicast 6-byte Ethernet MAC address.
func validEthernetMAC(s string) (net.HardwareAddr, bool) {
	mac, err := net.ParseMAC(s)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 {
		return nil, false
	}
	for _, b := range mac {
		if b != 0 {
			return mac, true
		}
	}
	return nil, false
}

// FieldError points at one problem in the config. Path uses dotted JSON
// names (e.g. "wans[0].pppoe.username") so the UI can highlight the field.
type FieldError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

type ValidationError struct {
	Errors []FieldError `json:"errors"`
}

func (v *ValidationError) Error() string {
	var parts []string
	for _, e := range v.Errors {
		parts = append(parts, e.Path+": "+e.Message)
	}
	return "invalid config: " + strings.Join(parts, "; ")
}

type validator struct {
	errs []FieldError
	// saved: the config is one this router already ran (see
	// ValidateSaved), so rules added in a later version are not applied.
	saved bool
}

func (v *validator) add(path, format string, args ...any) {
	v.errs = append(v.errs, FieldError{Path: path, Message: fmt.Sprintf(format, args...)})
}

var (
	reID       = regexp.MustCompile(`^[a-z][a-z0-9]{0,9}$`)
	reIfName   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,14}$`)
	reHostname = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$`)
	reDomain   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-.]{0,251}[a-zA-Z0-9])?$`)
	reAlias    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,31}$`)
	reTZ       = regexp.MustCompile(`^[A-Za-z_]+(/[A-Za-z0-9_+\-]+)*$`)
	// pppd option files are line based; forbid anything that could inject
	// extra options.
	rePPPText = regexp.MustCompile(`^[^\x00-\x1f"\\]*$`)
	// Rule and forward ids end up in nft comments; keep them plain.
	reObjID = regexp.MustCompile(`^[a-zA-Z0-9_\-]{1,40}$`)
)

// validDomainName enforces strict RFC 1035 label syntax (1..253 bytes total,
// each dot-separated label 1..63 bytes of [a-zA-Z0-9-] with no leading or
// trailing hyphen) matching DNSNova's parser.
func validDomainName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}

// validTZ accepts IANA zone names that exist. The zone database is
// embedded (time/tzdata) so the answer does not depend on the host.
func validTZ(tz string) bool {
	if tz == "Local" || !reTZ.MatchString(tz) {
		return false
	}
	_, err := time.LoadLocation(tz)
	return err == nil
}

// Validate checks the whole config and returns *ValidationError listing
// every problem, or nil.
func (c *Config) Validate() error { return c.validate(false) }

// ValidateSaved checks a config saved by this or an earlier version, as
// the router loads it at start-up. Rules added later, which a config an
// earlier version accepted may not meet, are left out: the router keeps
// running with it, and the next edit must fix it (Validate).
func (c *Config) ValidateSaved() error { return c.validate(true) }

func (c *Config) validate(saved bool) error {
	v := &validator{saved: saved}

	if !reHostname.MatchString(c.System.Hostname) {
		v.add("system.hostname", "Hostname may only contain letters, digits and hyphens")
	}
	if !reDomain.MatchString(c.System.Domain) || (!v.saved && (!validDomainName(c.System.Domain) || isReservedLocalDomain(c.System.Domain))) {
		v.add("system.domain", "Invalid domain name")
	}
	if !validTZ(c.System.Timezone) {
		v.add("system.timezone", "Unknown time zone")
	}

	ids := map[string]string{}
	devs := map[string]string{}
	claimDev := func(path, dev string) {
		if dev == "" {
			v.add(path, "Select an interface")
			return
		}
		if !reIfName.MatchString(dev) {
			v.add(path, "Invalid interface name")
			return
		}
		if prev, ok := devs[dev]; ok {
			v.add(path, "Interface %s is already used by %s", dev, prev)
			return
		}
		devs[dev] = path
	}
	claimID := func(path, id string) {
		if !reID.MatchString(id) {
			v.add(path, "ID must start with a lowercase letter, up to 10 letters/digits")
			return
		}
		if id == "any" || id == "self" || id == WGID {
			v.add(path, "ID %s is reserved", id)
			return
		}
		if _, ok := ids[id]; ok {
			v.add(path, "Duplicate ID %s", id)
			return
		}
		ids[id] = path
	}

	if len(c.WANs) == 0 {
		v.add("wans", "At least one WAN is required")
	}
	if len(c.WANs) > 8 {
		v.add("wans", "At most 8 WANs are supported")
	}
	for i := range c.WANs {
		w := &c.WANs[i]
		p := fmt.Sprintf("wans[%d]", i)
		claimID(p+".id", w.ID)
		claimDev(p+".device", w.Device)
		if strings.TrimSpace(w.Name) == "" {
			v.add(p+".name", "Name is required")
		}
		if w.MTU != 0 && (w.MTU < 1280 || w.MTU > 9000) {
			v.add(p+".mtu", "MTU must be between 1280 and 9000")
		}
		if w.MAC != "" {
			if _, ok := validEthernetMAC(w.MAC); !ok {
				v.add(p+".mac", "Invalid MAC address")
			}
		}
		vlanPath := p + ".vlan"
		if w.Type == WANPPPoE {
			vlanPath = p + ".pppoe.vlan"
		}
		if t := w.Tag(); t < 0 || t > 4094 {
			v.add(vlanPath, "VLAN must be between 1 and 4094")
		} else if t > 0 && len(w.LowerDevice()) > 15 {
			v.add(vlanPath, "Interface name with VLAN tag exceeds 15 characters")
		}
		switch w.Type {
		case WANDHCP:
		case WANPPPoE:
			if w.PPPoE == nil {
				v.add(p+".pppoe", "PPPoE credentials are required")
				break
			}
			if w.PPPoE.Username == "" {
				v.add(p+".pppoe.username", "Username is required")
			}
			if w.PPPoE.Password == "" {
				v.add(p+".pppoe.password", "Password is required")
			}
			for f, s := range map[string]string{"username": w.PPPoE.Username, "password": w.PPPoE.Password, "service": w.PPPoE.Service} {
				if !rePPPText.MatchString(s) || len(s) > 128 {
					v.add(p+".pppoe."+f, "Contains characters that are not allowed")
				}
			}
		case WANStatic:
			if w.Static == nil {
				v.add(p+".static", "Static IP settings are required")
				break
			}
			pfx, err := netip.ParsePrefix(w.Static.Address)
			if err != nil || !pfx.Addr().Is4() || pfx.Bits() < 1 || pfx.Bits() > 31 {
				v.add(p+".static.address", "Enter an IPv4 address with prefix, e.g. 203.0.113.10/24")
			} else if pfx.Bits() < 31 && (pfx.Addr() == pfx.Masked().Addr() || pfx.Addr() == broadcast4(pfx)) {
				v.add(p+".static.address", "Address cannot be the network or broadcast address")
			}
			gw, err := parsePlainAddr(w.Static.Gateway)
			if err != nil || !gw.Is4() {
				v.add(p+".static.gateway", "Invalid gateway address")
			} else if pfx.IsValid() && pfx.Addr().Is4() && pfx.Bits() >= 1 && pfx.Bits() <= 31 {
				if !pfx.Masked().Contains(gw) {
					v.add(p+".static.gateway", "Gateway is not in the same subnet")
				} else if gw == pfx.Addr() {
					v.add(p+".static.gateway", "Gateway cannot be the WAN's own address")
				} else if pfx.Bits() < 31 && (gw == pfx.Masked().Addr() || gw == broadcast4(pfx)) {
					v.add(p+".static.gateway", "Gateway cannot be the network or broadcast address")
				}
			}
			for j, d := range w.Static.DNS {
				if _, err := parsePlainAddr(d); err != nil {
					v.add(fmt.Sprintf("%s.static.dns[%d]", p, j), "Invalid DNS server address")
				}
			}
		default:
			v.add(p+".type", "Type must be DHCP, PPPoE or static")
		}
		if w.IPv6.Enabled && (w.IPv6.PrefixHint < 48 || w.IPv6.PrefixHint > 64) {
			v.add(p+".ipv6.prefix_hint", "Prefix length must be between 48 and 64")
		}
		if w.Weight < 1 || w.Weight > 100 {
			v.add(p+".weight", "Weight must be between 1 and 100")
		}
		for j, m := range w.Monitor {
			if a, err := parsePlainAddr(m); err != nil || !a.Is4() {
				v.add(fmt.Sprintf("%s.monitor[%d]", p, j), "Monitor address must be an IPv4 address")
			}
		}
		if w.QoS.Enabled {
			if w.QoS.DownloadMbps < 1 || w.QoS.DownloadMbps > 100000 {
				v.add(p+".qos.download_mbps", "Enter your real download speed (Mbps)")
			}
			if w.QoS.UploadMbps < 1 || w.QoS.UploadMbps > 100000 {
				v.add(p+".qos.upload_mbps", "Enter your real upload speed (Mbps)")
			}
		}
	}
	if len(c.EnabledWANs()) == 0 && len(c.WANs) > 0 {
		v.add("wans", "At least one WAN must be enabled")
	}
	switch c.MultiWAN.Mode {
	case MWFailover, MWBalance:
	default:
		v.add("multiwan.mode", "Mode must be failover or balance")
	}
	if c.MultiWAN.IntervalSec < 1 || c.MultiWAN.IntervalSec > 60 {
		v.add("multiwan.interval_sec", "Check interval must be between 1 and 60 seconds")
	}
	if c.MultiWAN.FailCount < 1 || c.MultiWAN.FailCount > 20 {
		v.add("multiwan.fail_count", "Failure count must be between 1 and 20")
	}

	if len(c.LANs) == 0 {
		v.add("lans", "At least one LAN is required")
	}
	var lanNets []netip.Prefix
	wanDevs := map[string]bool{}
	for i := range c.WANs {
		wanDevs[c.WANs[i].Device] = true
	}
	vlans := map[string]string{}
	// A VLAN rides on the interface that carries its port: the bridge the
	// port is in (gen/networkd.go), so two ports of one bridge are one.
	carrierOf := map[string]string{}
	for i := range c.LANs {
		if c.LANs[i].VLAN == 0 {
			for _, d := range c.LANs[i].Devices {
				carrierOf[d] = c.LANs[i].IfName()
			}
		}
	}
	seenV6Sub := map[int]bool{}
	own := map[netip.Addr]bool{} // GateNova's LAN addresses, which no relay may target
	for _, l := range c.LANs {
		if pfx, err := netip.ParsePrefix(l.Address); err == nil {
			own[pfx.Addr()] = true
		}
	}
	for _, vip := range c.HA.VirtualIPs {
		if pfx, err := netip.ParsePrefix(vip.Address); err == nil {
			own[pfx.Addr()] = true
		}
	}
	for i := range c.LANs {
		l := &c.LANs[i]
		p := fmt.Sprintf("lans[%d]", i)
		claimID(p+".id", l.ID)
		if strings.TrimSpace(l.Name) == "" {
			v.add(p+".name", "Name is required")
		}
		switch l.Role {
		case RoleTrusted, RoleIoT, RoleGuest, RoleCustom:
		default:
			v.add(p+".role", "Access must be trusted, IoT, guest or custom")
		}
		if i == 0 && (l.Role == RoleGuest || l.Role == RoleIoT) {
			v.add(p+".role", "The first LAN always reaches the web UI, so it cannot be a guest or IoT network")
		}
		if l.VLAN != 0 || l.Parent != "" {
			if l.VLAN < 1 || l.VLAN > 4094 {
				v.add(p+".vlan", "VLAN ID must be between 1 and 4094")
			}
			switch {
			case l.Parent == "" || l.VLAN == 0:
				v.add(p+".parent", "Choose the port that carries this VLAN")
			case !reIfName.MatchString(l.Parent):
				v.add(p+".parent", "Invalid interface name")
			case wanDevs[l.Parent]:
				v.add(p+".parent", "This port is used by a WAN")
			}
			if len(l.Devices) > 0 {
				v.add(p+".devices", "A VLAN network rides on its port; don't add untagged ports")
			}
			carrier := l.Parent
			if cr, ok := carrierOf[l.Parent]; ok && !v.saved { // since 1.3.0
				carrier = cr
			}
			key := fmt.Sprintf("%s.%d", carrier, l.VLAN)
			if prev, dup := vlans[key]; dup && l.VLAN > 0 {
				v.add(p+".vlan", "VLAN %d on %s is already used by %s", l.VLAN, carrier, prev)
			}
			vlans[key] = l.Name
		} else {
			if len(l.Devices) == 0 {
				v.add(p+".devices", "Select at least one interface")
			}
			for j, d := range l.Devices {
				claimDev(fmt.Sprintf("%s.devices[%d]", p, j), d)
			}
		}
		pfx, err := netip.ParsePrefix(l.Address)
		if err != nil || !pfx.Addr().Is4() || pfx.Bits() < 8 || pfx.Bits() > 30 {
			v.add(p+".address", "Enter the LAN address with prefix, e.g. 192.168.1.1/24")
			continue
		}
		bcast := broadcast4(pfx)
		if pfx.Addr() == pfx.Masked().Addr() || pfx.Addr() == bcast {
			v.add(p+".address", "The address cannot be the network or broadcast address")
		}
		for _, other := range lanNets {
			if other.Overlaps(pfx.Masked()) {
				v.add(p+".address", "Overlaps another LAN subnet")
			}
		}
		lanNets = append(lanNets, pfx.Masked())
		v.validateDHCPExtras(p, l.DHCP, pfx, own)
		if l.DHCP.Serves() {
			s, e1 := parsePlainAddr(l.DHCP.Start)
			e, e2 := parsePlainAddr(l.DHCP.End)
			switch {
			case e1 != nil || !s.Is4() || !pfx.Masked().Contains(s) || s == pfx.Masked().Addr() || s == bcast:
				v.add(p+".dhcp.start", "Start address must be a valid host inside the LAN subnet")
			case e2 != nil || !e.Is4() || !pfx.Masked().Contains(e) || e == pfx.Masked().Addr() || e == bcast:
				v.add(p+".dhcp.end", "End address must be a valid host inside the LAN subnet")
			case e.Less(s):
				v.add(p+".dhcp.end", "End address must not be lower than start address")
			case !pfx.Addr().Less(s) && !e.Less(pfx.Addr()):
				v.add(p+".dhcp.start", "DHCP range cannot include GateNova's own address")
			}
			if l.DHCP.LeaseHours < 1 || l.DHCP.LeaseHours > 720 {
				v.add(p+".dhcp.lease_hours", "Lease time must be between 1 and 720 hours")
			}
		}
		if len(l.DHCP.DNS) > MaxDHCPDNS {
			v.add(p+".dhcp.dns", "At most %d DNS servers", MaxDHCPDNS)
		}
		seenDNS := map[netip.Addr]bool{}
		for _, d := range l.DHCP.DNS {
			a, err := netip.ParseAddr(d)
			if err == nil {
				a = a.Unmap()
			}
			switch {
			case err != nil || a.Zone() != "":
				v.add(p+".dhcp.dns", "%q is not an IP address", d)
			case a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
				v.add(p+".dhcp.dns", "%s cannot be a DNS server for devices", d)
			case seenDNS[a]:
				v.add(p+".dhcp.dns", "%s is listed twice", d)
			}
			seenDNS[a] = true
		}
		seenMAC := map[string]bool{}
		seenIP := map[netip.Addr]bool{}
		for j, sl := range l.DHCP.StaticLeases {
			sp := fmt.Sprintf("%s.dhcp.static_leases[%d]", p, j)
			mac, ok := validEthernetMAC(sl.MAC)
			if !ok {
				v.add(sp+".mac", "Invalid MAC address")
			} else if seenMAC[mac.String()] {
				v.add(sp+".mac", "Duplicate MAC address")
			} else {
				seenMAC[mac.String()] = true
			}
			if a, err := parsePlainAddr(sl.IP); err != nil || !a.Is4() || !pfx.Masked().Contains(a) || a == pfx.Masked().Addr() || a == bcast {
				v.add(sp+".ip", "Address must be a valid host inside the LAN subnet")
			} else if a == pfx.Addr() {
				v.add(sp+".ip", "Static lease IP cannot be GateNova's own address")
			} else if seenIP[a] {
				v.add(sp+".ip", "Address already reserved for another device")
			} else {
				seenIP[a] = true
			}
			if sl.Name != "" && !reHostname.MatchString(sl.Name) {
				v.add(sp+".name", "Name may only contain letters, digits, and hyphens")
			}
		}
		if l.IPv6.SubnetID < 0 || l.IPv6.SubnetID > 255 {
			v.add(p+".ipv6.subnet_id", "Subnet ID must be between 0 and 255")
		} else if l.IPv6.Enabled {
			if seenV6Sub[l.IPv6.SubnetID] {
				v.add(p+".ipv6.subnet_id", "Subnet ID %d is already used by another LAN", l.IPv6.SubnetID)
			}
			seenV6Sub[l.IPv6.SubnetID] = true
		}
	}
	c.validateIPTV(v)

	c.validateDNS(v)
	c.validateDevices(v)

	aliasNames := map[string]bool{}
	for i, a := range c.Firewall.Aliases {
		p := fmt.Sprintf("firewall.aliases[%d]", i)
		if !reAlias.MatchString(a.Name) {
			v.add(p+".name", "Alias name must start with a letter and contain only letters, digits and underscores")
		} else if aliasNames[a.Name] {
			v.add(p+".name", "Duplicate alias name")
		}
		aliasNames[a.Name] = true
		if len(a.Values) == 0 {
			v.add(p+".values", "Enter at least one value")
		}
		seenVals := map[string]bool{}
		for j, val := range a.Values {
			vp := fmt.Sprintf("%s.values[%d]", p, j)
			switch a.Type {
			case AliasHosts:
				if !isAddrOrPrefix(val) {
					v.add(vp, "Must be an IP address or subnet")
				} else if seenVals[val] {
					v.add(vp, "Duplicate entry")
				}
			case AliasPorts:
				if !isPortSpec(val) {
					v.add(vp, "Must be a port or range, e.g. 443 or 8000-8100")
				} else if seenVals[val] {
					v.add(vp, "Duplicate entry")
				}
			default:
				v.add(p+".type", "Alias type must be hosts or ports")
			}
			seenVals[val] = true
		}
	}

	ruleIDs := map[string]bool{}
	for i := range c.Firewall.Rules {
		r := &c.Firewall.Rules[i]
		p := fmt.Sprintf("firewall.rules[%d]", i)
		if !reObjID.MatchString(r.ID) || ruleIDs[r.ID] {
			v.add(p+".id", "Missing or duplicate rule ID")
		}
		ruleIDs[r.ID] = true
		if c.FindLAN(r.Interface) == nil && c.FindWAN(r.Interface) == nil && !(r.Interface == WGID && c.WireGuard.Enabled) {
			v.add(p+".interface", "Interface does not exist")
		}
		switch r.Action {
		case ActPass, ActBlock, ActReject:
		default:
			v.add(p+".action", "Action must be pass, block or reject")
		}
		switch r.Family {
		case "any", "ipv4", "ipv6":
		default:
			v.add(p+".family", "Invalid IP version")
		}
		switch r.Protocol {
		case "any", "tcp", "udp", "tcp/udp", "icmp":
		default:
			v.add(p+".protocol", "Invalid protocol")
		}
		v.checkEndpoint(c, p+".source", r.Source, false)
		v.checkEndpoint(c, p+".destination", r.Destination, true)
		if r.DestPort != "" {
			if r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "tcp/udp" {
				v.add(p+".dest_port", "A port requires protocol TCP or UDP")
			}
			v.checkPort(c, p+".dest_port", r.DestPort)
		}
		if len(r.Description) > 200 {
			v.add(p+".description", "Description is too long")
		}
		if r.Schedule != nil {
			v.validateSchedule(p+".schedule", r.Schedule)
		}
	}
	for i, mac := range c.Firewall.Quarantined {
		hw, err := net.ParseMAC(mac)
		if err != nil || len(hw) != 6 {
			v.add(fmt.Sprintf("firewall.quarantined[%d]", i), "Enter a valid MAC address, e.g. aa:bb:cc:dd:ee:ff")
		}
	}
	c.validateThreatFeeds(v)
	c.validateCountries(v)

	routerAddrs := map[netip.Addr]bool{}
	for i := range c.LANs {
		if p, err := netip.ParsePrefix(c.LANs[i].Address); err == nil {
			routerAddrs[p.Addr()] = true
		}
	}
	type fwdKey struct{ wan, proto string }
	usedPorts := map[fwdKey][][2]int{}
	pfIDs := map[string]bool{}
	for i := range c.PortForwards {
		f := &c.PortForwards[i]
		p := fmt.Sprintf("port_forwards[%d]", i)
		if !reObjID.MatchString(f.ID) || pfIDs[f.ID] {
			v.add(p+".id", "Missing or duplicate ID")
		}
		pfIDs[f.ID] = true
		if strings.TrimSpace(f.Name) == "" {
			v.add(p+".name", "Service name is required")
		}
		if f.WAN != "any" && c.FindWAN(f.WAN) == nil {
			v.add(p+".wan", "WAN does not exist")
		}
		switch f.Protocol {
		case "tcp", "udp", "tcp/udp":
		default:
			v.add(p+".protocol", "Protocol must be TCP, UDP or TCP/UDP")
		}
		if !isPortSpec(f.ExternalPort) {
			v.add(p+".external_port", "Invalid external port")
		}
		if f.InternalPort != "" && !isPortSpec(f.InternalPort) {
			v.add(p+".internal_port", "Invalid internal port")
		}
		if f.InternalPort != "" && portSpan(f.ExternalPort) > 1 && f.InternalPort != f.ExternalPort {
			v.add(p+".internal_port", "With an external port range, leave the internal port empty or use the same range")
		}
		a, err := parsePlainAddr(f.InternalIP)
		inLAN := false
		for _, n := range lanNets {
			if err == nil && a.Is4() && n.Contains(a) && a != n.Addr() && a != broadcast4(n) {
				inLAN = true
			}
		}
		if !inLAN {
			v.add(p+".internal_ip", "Internal address must be a valid host inside a LAN subnet")
		} else if routerAddrs[a] {
			v.add(p+".internal_ip", "Forward to a device, not to GateNova itself")
		}
		if lo, hi, ok := ParsePortRange(f.ExternalPort); ok && f.Enabled {
			for _, proto := range []string{"tcp", "udp"} {
				if f.Protocol != proto && f.Protocol != "tcp/udp" {
					continue
				}
				wansToCheck := []string{f.WAN}
				if f.WAN != "any" {
					wansToCheck = append(wansToCheck, "any")
				}
				for _, wan := range wansToCheck {
					for _, r := range usedPorts[fwdKey{wan, proto}] {
						if lo <= r[1] && r[0] <= hi {
							v.add(p+".external_port", "Port is already forwarded")
						}
					}
				}
				if f.WAN == "any" { // conflicts with every specific WAN too
					for k, rs := range usedPorts {
						if k.proto == proto && k.wan != "any" {
							for _, r := range rs {
								if lo <= r[1] && r[0] <= hi {
									v.add(p+".external_port", "Port is already forwarded")
								}
							}
						}
					}
				}
				usedPorts[fwdKey{f.WAN, proto}] = append(usedPorts[fwdKey{f.WAN, proto}], [2]int{lo, hi})
			}
		}
		v.checkEndpoint(c, p+".source", f.Source, false)
		if f.Source != "" && f.Source != "any" && !strings.HasSuffix(f.Source, "-net") && !strings.HasPrefix(f.Source, "alias:") {
			if sa, serr := parsePlainAddr(f.Source); serr == nil && !sa.Is4() {
				v.add(p+".source", "Port forward source must be an IPv4 address or subnet")
			} else if sp, perr := netip.ParsePrefix(f.Source); perr == nil && !sp.Addr().Is4() {
				v.add(p+".source", "Port forward source must be an IPv4 address or subnet")
			}
		}
		if f.Enabled && f.Reflection {
			if portRangeHits(f.ExternalPort, c.Management.HTTPSPort) {
				// Reflection on the management port would hijack the web interface from LAN.
				v.add(p+".external_port", "Port is used by the web interface; NAT reflection cannot be enabled")
			} else if c.Management.SSH.Enabled && portRangeHits(f.ExternalPort, c.Management.SSH.Port) {
				v.add(p+".external_port", "Port is used by SSH; NAT reflection cannot be enabled")
			}
		}
	}

	if c.Management.HTTPSPort < 1 || c.Management.HTTPSPort > 65535 {
		v.add("management.https_port", "Port must be between 1 and 65535")
	} else {
		for _, used := range []struct {
			port int
			what string
		}{{80, "HTTP redirect"}, {53, "DNS"}, {67, "DHCP"}, {UPnPHTTPPort, "UPnP"}} {
			if c.Management.HTTPSPort == used.port {
				v.add("management.https_port", "Port %d is reserved for %s", used.port, used.what)
				break
			}
		}
	}
	if len(c.Management.AllowLANs) == 0 {
		v.add("management.allow_lans", "At least one LAN must allow management")
	}
	seenAllow := map[string]bool{}
	for i, id := range c.Management.AllowLANs {
		if seenAllow[id] {
			v.add(fmt.Sprintf("management.allow_lans[%d]", i), "Duplicate network")
			continue
		}
		seenAllow[id] = true
		if id == WGID {
			if !c.WireGuard.Enabled {
				v.add(fmt.Sprintf("management.allow_lans[%d]", i), "WireGuard is off")
			}
		} else if l := c.FindLAN(id); l == nil {
			v.add(fmt.Sprintf("management.allow_lans[%d]", i), "LAN does not exist")
		} else if l.Role == RoleGuest || l.Role == RoleIoT {
			v.add(fmt.Sprintf("management.allow_lans[%d]", i), "Guest and IoT networks cannot reach the web interface")
		}
	}
	if p := c.Management.SSH.Port; p < 1 || p > 65535 {
		v.add("management.ssh.port", "Port must be between 1 and 65535")
	} else if c.Management.SSH.Enabled {
		for _, used := range []struct {
			port int
			what string
		}{{80, "the web interface"}, {c.Management.HTTPSPort, "the web interface"}, {53, "DNS"}, {67, "DHCP"}, {UPnPHTTPPort, "UPnP"}} {
			if p == used.port {
				v.add("management.ssh.port", "Port %d is used by %s", p, used.what)
				break
			}
		}
	}
	if c.Management.ConfirmSeconds < 15 || c.Management.ConfirmSeconds > 600 {
		v.add("management.confirm_seconds", "Confirm timeout must be between 15 and 600 seconds")
	}

	c.validateWireGuard(v)
	c.validateExtras(v)
	c.validateNotify(v)
	c.validateUpdate(v)
	c.validateHA(v)
	if len(v.errs) > 0 {
		return &ValidationError{Errors: v.errs}
	}
	return nil
}

func (v *validator) checkEndpoint(c *Config, path, s string, allowSelf bool) {
	switch {
	case s == "any":
	case s == "self" && allowSelf:
	case s == WGID+"-net":
		if !c.WireGuard.Enabled {
			v.add(path, "WireGuard is off")
		}
	case strings.HasSuffix(s, "-net"):
		if c.FindLAN(strings.TrimSuffix(s, "-net")) == nil {
			v.add(path, "Network %s not found", s)
		}
	case strings.HasPrefix(s, "alias:"):
		a := c.FindAlias(strings.TrimPrefix(s, "alias:"))
		if a == nil {
			v.add(path, "Alias %s not found", strings.TrimPrefix(s, "alias:"))
		} else if a.Type != AliasHosts {
			v.add(path, "A hosts alias is required here")
		}
	case isAddrOrPrefix(s):
	default:
		v.add(path, "Invalid address")
	}
}

func (v *validator) checkIPv4Endpoint(c *Config, path, s string, allowNet bool) {
	switch {
	case s == "any":
	case allowNet && s == WGID+"-net":
		if !c.WireGuard.Enabled {
			v.add(path, "WireGuard is off")
		}
	case allowNet && strings.HasSuffix(s, "-net"):
		if c.FindLAN(strings.TrimSuffix(s, "-net")) == nil {
			v.add(path, "Network %s not found", s)
		}
	case strings.HasPrefix(s, "alias:"):
		a := c.FindAlias(strings.TrimPrefix(s, "alias:"))
		if a == nil {
			v.add(path, "Alias %s not found", strings.TrimPrefix(s, "alias:"))
		} else if a.Type != AliasHosts {
			v.add(path, "A hosts alias is required here")
		} else {
			hasV4 := false
			for _, val := range a.Values {
				if addr, err := parsePlainAddr(val); err == nil && addr.Is4() {
					hasV4 = true
					break
				}
				if pfx, err := netip.ParsePrefix(val); err == nil && pfx.Addr().Is4() {
					hasV4 = true
					break
				}
			}
			if !hasV4 {
				v.add(path, "Alias contains no IPv4 addresses")
			}
		}
	default:
		if addr, err := parsePlainAddr(s); err == nil && addr.Is4() {
			return
		}
		if pfx, err := netip.ParsePrefix(s); err == nil && pfx.Addr().Is4() && pfx.Addr().Zone() == "" {
			return
		}
		v.add(path, "Enter an IPv4 address, CIDR, or hosts alias")
	}
}

func (v *validator) checkPort(c *Config, path, s string) {
	if strings.HasPrefix(s, "alias:") {
		a := c.FindAlias(strings.TrimPrefix(s, "alias:"))
		if a == nil {
			v.add(path, "Alias not found")
		} else if a.Type != AliasPorts {
			v.add(path, "A ports alias is required here")
		}
		return
	}
	if !isPortSpec(s) {
		v.add(path, "Invalid port")
	}
}

func isAddrOrPrefix(s string) bool {
	if _, err := parsePlainAddr(s); err == nil {
		return true
	}
	p, err := netip.ParsePrefix(s)
	return err == nil && p.Addr().Zone() == ""
}

// isPortSpec accepts "443" or "8000-8100".
func isPortSpec(s string) bool {
	lo, hi, ok := ParsePortRange(s)
	return ok && lo >= 1 && hi <= 65535 && lo <= hi
}

func ParsePortRange(s string) (lo, hi int, ok bool) {
	a, b, isRange := strings.Cut(s, "-")
	lo, err := strconv.Atoi(a)
	if err != nil {
		return 0, 0, false
	}
	hi = lo
	if isRange {
		if hi, err = strconv.Atoi(b); err != nil {
			return 0, 0, false
		}
	}
	return lo, hi, true
}

func portSpan(s string) int {
	lo, hi, ok := ParsePortRange(s)
	if !ok {
		return 0
	}
	return hi - lo + 1
}

func portRangeHits(s string, port int) bool {
	lo, hi, ok := ParsePortRange(s)
	return ok && port >= lo && port <= hi
}

const (
	maxThreatFeedLists  = 8
	maxThreatAllowedIPs = 200
)

var reCountryCode = regexp.MustCompile(`^[A-Z]{2}$`)

func (c *Config) validateCountries(v *validator) {
	cb := &c.Firewall.Countries
	if !cb.Enabled {
		return
	}
	if cb.Mode != CountryBlock && cb.Mode != CountryAllow {
		v.add("firewall.countries.mode", "Choose to block the listed countries or allow only them")
	}
	if len(cb.Codes) == 0 {
		v.add("firewall.countries.codes", "Choose at least one country")
	}
	for i, code := range cb.Codes {
		if !reCountryCode.MatchString(code) {
			v.add(fmt.Sprintf("firewall.countries.codes[%d]", i), "Enter a two-letter country code, e.g. DE")
		}
	}
	if cb.Mirror != "" && !publicHTTPS(cb.Mirror) {
		v.add("firewall.countries.mirror", "Enter a valid public https:// address")
	}
}

// publicHTTPS reports whether raw is an https address on a public host.
func publicHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || strings.ContainsAny(raw, " \t\r\n") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".local") {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified())
	}
	return true
}

func (c *Config) validateThreatFeeds(v *validator) {
	tf := &c.Firewall.ThreatFeeds
	if len(tf.CustomLists) > maxThreatFeedLists {
		v.add("firewall.threat_feeds.custom_lists", "Enter at most %d custom threat feed URLs", maxThreatFeedLists)
	}
	seenURL := map[string]bool{}
	for i, raw := range tf.CustomLists {
		p := fmt.Sprintf("firewall.threat_feeds.custom_lists[%d]", i)
		u, err := url.Parse(raw)
		host := ""
		if u != nil {
			host = strings.ToLower(u.Hostname())
		}
		badHost := host == "" || host == "localhost" || strings.HasSuffix(host, ".local")
		if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
			if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
				badHost = true
			}
		}
		switch {
		case err != nil || u.Scheme != "https" || u.User != nil || badHost || strings.ContainsAny(raw, " \t\r\n"):
			v.add(p, "Enter a valid public https:// threat feed URL")
		case seenURL[raw]:
			v.add(p, "Duplicate threat feed URL")
		}
		seenURL[raw] = true
	}
	if len(tf.AllowedIPs) > maxThreatAllowedIPs {
		v.add("firewall.threat_feeds.allowed_ips", "Enter at most %d allowlist entries", maxThreatAllowedIPs)
	}
	seenIP := map[string]bool{}
	for i, raw := range tf.AllowedIPs {
		p := fmt.Sprintf("firewall.threat_feeds.allowed_ips[%d]", i)
		if !isAddrOrPrefix(raw) {
			v.add(p, "Enter a valid IP address or CIDR subnet")
		} else if seenIP[raw] {
			v.add(p, "Duplicate entry")
		}
		seenIP[raw] = true
	}
}
