package agent

import (
	"net"
	"net/netip"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

// ifacePrefixes returns the addresses on interface name with their
// prefix lengths, link-local and loopback ones left out.
func ifacePrefixes(name string) []netip.Prefix {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, _ := ifc.Addrs()
	var out []netip.Prefix
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		p, err := netip.ParsePrefix(ipn.String())
		if err != nil || p.Addr().IsLinkLocalUnicast() || p.Addr().IsLoopback() {
			continue
		}
		out = append(out, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()))
	}
	return out
}

// matchLive collects what the rule match lookup needs beyond the
// configuration: the router's current addresses, its WAN networks, the
// IPv6 prefixes on each LAN, the threat feed lists and the country lists.
func (a *Agent) matchLive(cfg *config.Config) *gen.MatchLive {
	live := &gen.MatchLive{LANNets6: map[string][]netip.Prefix{}}
	if a.sys.DryRun() {
		return live
	}
	for _, w := range cfg.EnabledWANs() {
		for _, p := range ifacePrefixes(w.IfName()) {
			live.SelfAddrs = append(live.SelfAddrs, p.Addr())
			live.WANNets = append(live.WANNets, p.Masked())
		}
	}
	for i := range cfg.LANs {
		l := &cfg.LANs[i]
		for _, p := range ifacePrefixes(l.IfName()) {
			live.SelfAddrs = append(live.SelfAddrs, p.Addr())
			if p.Addr().Is6() {
				live.LANNets6[l.ID] = append(live.LANNets6[l.ID], p.Masked())
			}
		}
	}
	if cfg.WireGuard.Enabled {
		for _, p := range ifacePrefixes(config.WGIfName) {
			live.SelfAddrs = append(live.SelfAddrs, p.Addr())
		}
	}
	if tf := cfg.Firewall.ThreatFeeds; tf.Enabled {
		listed := parsePrefixes(readCachedList(a.sys, threatV4StorePath))
		listed = append(listed, parsePrefixes(readCachedList(a.sys, threatV6StorePath))...)
		allowed := parsePrefixes(tf.AllowedIPs)
		live.Threat = func(x netip.Addr) bool {
			return containsAddr(listed, x) && !containsAddr(allowed, x)
		}
	}
	if gen.CountryBlocking(cfg) {
		if sel, err := a.readCountries(cfg.Firewall.Countries.Codes); err == nil {
			live.CountryIn, live.CountryOut = countryChecks(sel, cfg.Firewall.Countries)
		}
	}
	return live
}

// parsePrefixes reads addresses and CIDR prefixes, skipping anything else.
func parsePrefixes(items []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(items))
	for _, s := range items {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else if x, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(x.Unmap(), x.Unmap().BitLen()))
		}
	}
	return out
}

func containsAddr(ps []netip.Prefix, x netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(x) {
			return true
		}
	}
	return false
}
