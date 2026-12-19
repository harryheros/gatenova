package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// Route sends a network to a next hop on one of the router's own networks
// (another router on the LAN, for example).
type Route struct {
	ID          string `json:"id"`
	Enabled     bool   `json:"enabled"`
	Destination string `json:"destination"` // IPv4 network, e.g. 10.50.0.0/16
	Gateway     string `json:"gateway"`     // IPv4 next hop on a local network
	Description string `json:"description"`
}

const (
	PolicyFallbackDefault = "default" // fall back to default multi-WAN routing if target WAN is down
	PolicyFallbackDrop    = "drop"    // kill switch: drop matching traffic if target WAN is down
)

// PolicyRoute steers matching outbound IPv4 traffic from local networks
// through a specific WAN instead of the default multi-WAN policy.
type PolicyRoute struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Source      string `json:"source"`      // "any", "<lan>-net", "wg-net", IPv4/CIDR, or "alias:<name>"
	Destination string `json:"destination"` // "any", IPv4/CIDR, or "alias:<name>"
	Protocol    string `json:"protocol"`    // "any", "tcp", "udp", "tcp/udp", "icmp"
	DestPort    string `json:"dest_port"`   // "", port/range, or "alias:<name>"
	WAN         string `json:"wan"`         // target WAN ID
	Fallback    string `json:"fallback"`    // "default" or "drop"
}

const (
	DDNSCloudflare = "cloudflare"
	DDNSDuckDNS    = "duckdns"
	DDNSDynv6      = "dynv6"
	DDNSNoIP       = "noip"
	DDNSCustom     = "custom"
)

// DDNS keeps a host name pointed at a WAN's IPv4 address.
type DDNS struct {
	ID       string `json:"id"`
	Enabled  bool   `json:"enabled"`
	Provider string `json:"provider"`
	Hostname string `json:"hostname"`
	WAN      string `json:"wan"`
	Username string `json:"username"` // No-IP
	Token    string `json:"token"`    // API token, or the password for No-IP
	// URL is the custom provider's update address; {hostname} and {ip} are
	// filled in.
	URL string `json:"url"`
}

// UPnP lets devices on the chosen networks open ports on one WAN by
// themselves (UPnP IGD, NAT-PMP and PCP). Off by default.
type UPnP struct {
	Enabled bool     `json:"enabled"`
	WAN     string   `json:"wan"`
	LANs    []string `json:"lans"`
}

func (c *Config) normalizeExtras() {
	if c.Routes == nil {
		c.Routes = []Route{}
	}
	if c.PolicyRoutes == nil {
		c.PolicyRoutes = []PolicyRoute{}
	}
	for i := range c.PolicyRoutes {
		pr := &c.PolicyRoutes[i]
		if pr.Source == "" {
			pr.Source = "any"
		}
		if pr.Destination == "" {
			pr.Destination = "any"
		}
		if pr.Protocol == "" {
			pr.Protocol = "any"
		}
		if pr.Fallback == "" {
			pr.Fallback = PolicyFallbackDefault
		}
	}
	if c.DDNS == nil {
		c.DDNS = []DDNS{}
	}
	if c.UPnP.LANs == nil {
		c.UPnP.LANs = []string{}
	}
}

func (c *Config) validateExtras(v *validator) {
	var local []netip.Prefix // networks the router is on
	var own []netip.Addr
	for i := range c.LANs {
		if p, err := netip.ParsePrefix(c.LANs[i].Address); err == nil {
			local = append(local, p.Masked())
			own = append(own, p.Addr())
		}
	}
	if c.WireGuard.Enabled {
		if p := c.WireGuard.Prefix(); p.IsValid() {
			local = append(local, p.Masked())
			own = append(own, p.Addr())
		}
	}
	ids := map[string]bool{}
	dests := map[netip.Prefix]bool{}
	for i := range c.Routes {
		r := &c.Routes[i]
		p := fmt.Sprintf("routes[%d]", i)
		if !reObjID.MatchString(r.ID) || ids[r.ID] {
			v.add(p+".id", "Missing or duplicate route ID")
		}
		ids[r.ID] = true
		d, err := netip.ParsePrefix(r.Destination)
		switch {
		case err != nil || !d.Addr().Is4() || d != d.Masked():
			v.add(p+".destination", "Enter a network such as 10.50.0.0/16")
		case d.Bits() == 0:
			v.add(p+".destination", "The default route comes from your WANs")
		case dests[d]:
			v.add(p+".destination", "Another route already covers this network")
		default:
			for _, l := range local {
				if l.Overlaps(d) {
					v.add(p+".destination", "Overlaps one of the router's own networks")
					break
				}
			}
			dests[d] = true
		}
		gw, err := parsePlainAddr(r.Gateway)
		onLocal := false
		isNetOrBcast := false
		for _, l := range local {
			if err == nil && gw.Is4() && l.Contains(gw) {
				onLocal = true
				if l.Bits() < 31 && (gw == l.Addr() || gw == broadcast4(l)) {
					isNetOrBcast = true
				}
			}
		}
		isOwn := false
		for _, a := range own {
			if a == gw {
				isOwn = true
			}
		}
		switch {
		case err != nil || !gw.Is4():
			v.add(p+".gateway", "Enter a valid IPv4 gateway address")
		case isOwn:
			v.add(p+".gateway", "Gateway cannot be the router's own address")
		case !onLocal || isNetOrBcast:
			v.add(p+".gateway", "Gateway must be a valid host on one of the router's networks")
		}
	}

	ids = map[string]bool{}
	for i := range c.PolicyRoutes {
		pr := &c.PolicyRoutes[i]
		p := fmt.Sprintf("policy_routes[%d]", i)
		if !reObjID.MatchString(pr.ID) || ids[pr.ID] {
			v.add(p+".id", "Missing or duplicate policy route ID")
		}
		ids[pr.ID] = true
		if name := strings.TrimSpace(pr.Name); name == "" {
			v.add(p+".name", "Name is required")
		} else if len(name) > 64 {
			v.add(p+".name", "Name must be 64 characters or fewer")
		}
		v.checkIPv4Endpoint(c, p+".source", pr.Source, true)
		v.checkIPv4Endpoint(c, p+".destination", pr.Destination, false)
		switch pr.Protocol {
		case "any", "tcp", "udp", "tcp/udp", "icmp":
		default:
			v.add(p+".protocol", "Protocol must be any, TCP, UDP, TCP/UDP, or ICMP")
		}
		if pr.DestPort != "" {
			if pr.Protocol != "tcp" && pr.Protocol != "udp" && pr.Protocol != "tcp/udp" {
				v.add(p+".dest_port", "Ports only apply to TCP or UDP")
			} else {
				v.checkPort(c, p+".dest_port", pr.DestPort)
			}
		}
		if pr.WAN == WGID {
			if !c.WireGuard.Enabled {
				v.add(p+".wan", "WireGuard is off")
			}
		} else if c.FindWAN(pr.WAN) == nil {
			v.add(p+".wan", "Target gateway does not exist")
		}
		switch pr.Fallback {
		case PolicyFallbackDefault, PolicyFallbackDrop:
		default:
			v.add(p+".fallback", "Fallback must be default or drop")
		}
	}

	ids = map[string]bool{}
	for i := range c.DDNS {
		d := &c.DDNS[i]
		p := fmt.Sprintf("ddns[%d]", i)
		if !reObjID.MatchString(d.ID) || ids[d.ID] {
			v.add(p+".id", "Missing or duplicate ID")
		}
		ids[d.ID] = true
		if !strings.Contains(d.Hostname, ".") || !reDomain.MatchString(d.Hostname) {
			v.add(p+".hostname", "Enter the full host name, e.g. home.example.com")
		}
		if c.FindWAN(d.WAN) == nil {
			v.add(p+".wan", "WAN does not exist")
		}
		needToken := true
		switch d.Provider {
		case DDNSCloudflare, DDNSDynv6:
		case DDNSDuckDNS:
			if !strings.HasSuffix(d.Hostname, ".duckdns.org") {
				v.add(p+".hostname", "DuckDNS names end in .duckdns.org")
			}
		case DDNSNoIP:
			if strings.TrimSpace(d.Username) == "" {
				v.add(p+".username", "Enter your No-IP username")
			}
		case DDNSCustom:
			needToken = false
			u, uerr := url.Parse(strings.ReplaceAll(d.URL, "{ip}", "203.0.113.1"))
			if uerr != nil || u.Scheme != "https" || u.Host == "" || !strings.Contains(d.URL, "{ip}") || strings.ContainsAny(d.URL, " \r\n\t") {
				v.add(p+".url", "Enter an https:// URL containing {ip}")
			}
		default:
			v.add(p+".provider", "Choose a provider")
		}
		if needToken && strings.TrimSpace(d.Token) == "" {
			v.add(p+".token", "Enter the token from your provider")
		}
	}

	if u := &c.UPnP; u.Enabled {
		if w := c.FindWAN(u.WAN); w == nil || !w.Enabled {
			v.add("upnp.wan", "Choose an enabled WAN")
		}
		if len(u.LANs) == 0 {
			v.add("upnp.lans", "Choose at least one network")
		}
		seenUPnP := map[string]bool{}
		for i, id := range u.LANs {
			l := c.FindLAN(id)
			switch {
			case seenUPnP[id]:
				v.add(fmt.Sprintf("upnp.lans[%d]", i), "Duplicate network")
			case l == nil:
				v.add(fmt.Sprintf("upnp.lans[%d]", i), "LAN does not exist")
			case l.Role == RoleGuest:
				v.add(fmt.Sprintf("upnp.lans[%d]", i), "Guest networks cannot open ports")
			}
			seenUPnP[id] = true
		}
	}
}
