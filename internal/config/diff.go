package config

import (
	"encoding/json"
	"fmt"
	"reflect"
)

// Change is one human-readable line in the "pending changes" list.
type Change struct {
	confirm bool   // Computed from the live configs, never from display text.
	Section string `json:"section"`
	Text    string `json:"text"`
}

// Diff summarises what would change going from a to b. Lines are written
// for people, not machines: "Added port forward \"NAS\"" rather than a JSON patch.
func Diff(a, b *Config) []Change {
	var out []Change
	risk := make(map[string]bool)
	add := func(sec, format string, args ...any) {
		if _, ok := risk[sec]; !ok {
			risk[sec] = confirmSection(a, b, sec)
		}
		out = append(out, Change{confirm: risk[sec], Section: sec, Text: fmt.Sprintf(format, args...)})
	}

	if !reflect.DeepEqual(a.System, b.System) {
		add("system", "System settings")
	}

	diffByID(a.WANs, b.WANs, func(w WAN) string { return w.ID }, func(w WAN) string { return w.Name },
		func(kind, name string) { add("wan", "%s WAN \"%s\"", kind, name) })
	// A WAN's routing table and mark follow its place in the list.
	if wanID := func(w WAN) string { return w.ID }; sameSetByID(a.WANs, b.WANs, wanID) && !sameOrderByID(a.WANs, b.WANs, wanID) {
		add("wan", "Reordered WANs")
	}
	if !reflect.DeepEqual(a.MultiWAN, b.MultiWAN) {
		add("multiwan", "Multi-WAN settings")
	}
	diffByID(a.LANs, b.LANs, func(l LAN) string { return l.ID }, func(l LAN) string { return l.Name },
		func(kind, name string) { add("lan", "%s LAN \"%s\"", kind, name) })
	// The first LAN always reaches the web interface.
	if lanID := func(l LAN) string { return l.ID }; sameSetByID(a.LANs, b.LANs, lanID) && !sameOrderByID(a.LANs, b.LANs, lanID) {
		add("lan", "Reordered LANs")
	}
	if !jsonEqual(a.DNS, b.DNS) {
		add("dns", "DNS settings")
	}
	diffByID(a.Firewall.Aliases, b.Firewall.Aliases, func(x Alias) string { return x.Name }, func(x Alias) string { return x.Name },
		func(kind, name string) { add("alias", "%s alias \"%s\"", kind, name) })
	diffByID(a.Firewall.Rules, b.Firewall.Rules, func(r Rule) string { return r.ID }, ruleLabel,
		func(kind, name string) { add("rule", "%s firewall rule \"%s\"", kind, name) })
	if sameSet(a.Firewall.Rules, b.Firewall.Rules) && !sameOrder(a.Firewall.Rules, b.Firewall.Rules) {
		add("rule", "Reordered firewall rules")
	}
	if a.Firewall.LogsDefaultDrop() != b.Firewall.LogsDefaultDrop() {
		if b.Firewall.LogsDefaultDrop() {
			add("firewall_log", "Enabled default drop logging")
		} else {
			add("firewall_log", "Disabled default drop logging")
		}
	}
	diffStringSet(a.Firewall.Quarantined, b.Firewall.Quarantined, func(kind, mac string) {
		if kind == "Added" {
			add("firewall_quarantine", "Quarantined device %s", mac)
		} else {
			add("firewall_quarantine", "Released quarantined device %s", mac)
		}
	})
	if !reflect.DeepEqual(a.Firewall.ThreatFeeds, b.Firewall.ThreatFeeds) {
		add("firewall_feeds", "Threat IP feed settings")
	}
	if !reflect.DeepEqual(a.Firewall.Countries, b.Firewall.Countries) {
		add("firewall_countries", "Country blocking settings")
	}
	diffByID(a.PortForwards, b.PortForwards, func(p PortForward) string { return p.ID }, func(p PortForward) string { return p.Name },
		func(kind, name string) { add("forward", "%s port forward \"%s\"", kind, name) })
	if !reflect.DeepEqual(a.Management, b.Management) {
		add("management", "Management settings")
	}
	wa, wb := a.WireGuard, b.WireGuard
	wa.Peers, wb.Peers = nil, nil
	if !reflect.DeepEqual(wa, wb) {
		add("vpn", "WireGuard settings")
	}
	diffByID(a.Routes, b.Routes, func(r Route) string { return r.ID }, func(r Route) string { return r.Destination },
		func(kind, name string) { add("route", "%s route to %s", kind, name) })
	diffByID(a.PolicyRoutes, b.PolicyRoutes, func(r PolicyRoute) string { return r.ID }, func(r PolicyRoute) string {
		if r.Name != "" {
			return r.Name
		}
		return r.ID
	}, func(kind, name string) { add("policy_route", "%s policy route \"%s\"", kind, name) })
	if sameSetByID(a.PolicyRoutes, b.PolicyRoutes, func(r PolicyRoute) string { return r.ID }) &&
		!sameOrderByID(a.PolicyRoutes, b.PolicyRoutes, func(r PolicyRoute) string { return r.ID }) {
		add("policy_route", "Reordered policy routes")
	}
	diffByID(a.DDNS, b.DDNS, func(d DDNS) string { return d.ID }, func(d DDNS) string { return d.Hostname },
		func(kind, name string) { add("ddns", "%s dynamic DNS \"%s\"", kind, name) })
	if !reflect.DeepEqual(a.Notify, b.Notify) {
		add("notify", "Notification settings")
	}
	if !reflect.DeepEqual(a.Syslog, b.Syslog) {
		add("syslog", "Remote syslog settings")
	}
	if !reflect.DeepEqual(a.UPnP, b.UPnP) {
		add("upnp", "UPnP settings")
	}
	if a.IPTV != b.IPTV {
		add("iptv", "IPTV settings")
	}
	if a.Update != b.Update {
		add("update", "Update settings")
	}
	if !reflect.DeepEqual(a.HA, b.HA) {
		add("ha", "High Availability settings")
	}
	diffByID(a.WireGuard.Peers, b.WireGuard.Peers, func(p WGPeer) string { return p.ID }, func(p WGPeer) string { return p.Name },
		func(kind, name string) { add("peer", "%s VPN peer \"%s\"", kind, name) })
	diffByID(a.Devices, b.Devices, func(d DeviceMeta) string { return canonicalMAC(d.MAC) }, deviceMetaLabel,
		func(kind, name string) { add("device", "%s device details \"%s\"", kind, name) })
	return out
}

// NeedsConfirm reports whether a change could cut the administrator off
// from the web UI. Those changes roll back automatically unless confirmed.
func NeedsConfirm(changes []Change) bool {
	for _, c := range changes {
		if c.confirm {
			return true
		}
	}
	return false
}

func ruleLabel(r Rule) string {
	if r.Description != "" {
		return r.Description
	}
	return r.ID
}

func diffByID[T any](a, b []T, id func(T) string, label func(T) string, emit func(kind, name string)) {
	am := map[string]T{}
	for _, x := range a {
		am[id(x)] = x
	}
	bm := map[string]bool{}
	for _, y := range b {
		bm[id(y)] = true
		x, ok := am[id(y)]
		if !ok {
			emit("Added", label(y))
		} else if !jsonEqual(x, y) {
			emit("Modified", label(y))
		}
	}
	for _, x := range a {
		if !bm[id(x)] {
			emit("Deleted", label(x))
		}
	}
}

func jsonEqual(a, b any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func sameSet(a, b []Rule) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]bool{}
	for _, r := range a {
		m[r.ID] = true
	}
	for _, r := range b {
		if !m[r.ID] {
			return false
		}
	}
	return true
}

func sameOrder(a, b []Rule) bool {
	for i := range a {
		if a[i].ID != b[i].ID {
			return false
		}
	}
	return true
}

func diffStringSet(a, b []string, emit func(kind, v string)) {
	am, bm := map[string]bool{}, map[string]bool{}
	for _, x := range a {
		am[x] = true
	}
	for _, y := range b {
		bm[y] = true
		if !am[y] {
			emit("Added", y)
		}
	}
	for _, x := range a {
		if !bm[x] {
			emit("Deleted", x)
		}
	}
}

func sameSetByID[T any](a, b []T, id func(T) string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]bool{}
	for _, x := range a {
		m[id(x)] = true
	}
	for _, y := range b {
		if !m[id(y)] {
			return false
		}
	}
	return true
}

func sameOrderByID[T any](a, b []T, id func(T) string) bool {
	for i := range a {
		if id(a[i]) != id(b[i]) {
			return false
		}
	}
	return true
}
