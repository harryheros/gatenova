package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// DHCPRelay is the DHCP mode that forwards a LAN's requests to another
// server instead of handing out addresses.
const DHCPRelay = "relay"

const (
	// MaxDHCPRelay is how many servers a LAN's requests may go to.
	MaxDHCPRelay = 4
	// MaxDHCPOptions is how many extra options a LAN may hand out.
	MaxDHCPOptions = 16
)

// Serves says GateNova hands out the LAN's addresses.
func (d DHCP) Serves() bool { return d.Enabled && d.Mode != DHCPRelay }

// Relays says GateNova forwards the LAN's DHCP requests to other servers.
func (d DHCP) Relays() bool { return d.Enabled && d.Mode == DHCPRelay }

// DHCPOption is one extra option. Type says how Value is sent: "ip" (IPv4
// addresses), "text", "hex" (bytes) or "domains" (a search list).
type DHCPOption struct {
	Code  int    `json:"code"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Options with a fixed meaning take only their own kind of value. dnsmasq
// reads the address options as addresses and would not start with
// anything else there; it sends the name options as text whatever was
// typed.
var dhcpOptionTypes = map[int]string{43: "hex", 119: "domains"}

func init() {
	for _, c := range []int{7, 9, 16, 21, 32, 33, 41, 42, 44, 45, 48, 49, 65, 68, 69, 70, 71, 74, 92, 120, 150} {
		dhcpOptionTypes[c] = "ip"
	}
	for _, c := range []int{17, 18, 40, 64, 66, 67, 100, 101, 114, 252} {
		dhcpOptionTypes[c] = "text"
	}
}

// dhcpReserved explains options that are not GateNova's users' to set.
func dhcpReserved(code int) string {
	switch {
	case code == 1 || code == 3 || code == 6 || code == 12 || code == 15 || code == 28 || code == 51:
		return fmt.Sprintf("GateNova sets option %d itself", code)
	case code <= 0 || code >= 255 || code >= 50 && code <= 61 || code == 82 || code == 91:
		return fmt.Sprintf("Option %d is part of how DHCP works and cannot be set", code)
	}
	return ""
}

// SplitList splits a value typed as a list: commas, spaces or new lines.
func SplitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}

// HexBytes reads hex bytes typed as 01:02:ab, 01 02 ab, 01-02-ab or 0102ab.
func HexBytes(s string) ([]byte, bool) {
	h := strings.NewReplacer(":", "", " ", "", "-", "").Replace(strings.TrimSpace(s))
	if h == "" || len(h)%2 != 0 {
		return nil, false
	}
	out := make([]byte, len(h)/2)
	for i := range out {
		b, err := strconv.ParseUint(h[2*i:2*i+2], 16, 8)
		if err != nil {
			return nil, false
		}
		out[i] = byte(b)
	}
	return out, true
}

// validateDHCPExtras checks a LAN's relay servers and extra options. p is
// the LAN's path, pfx its address.
func (v *validator) validateDHCPExtras(p string, d DHCP, pfx netip.Prefix, own map[netip.Addr]bool) {
	switch d.Mode {
	case "", DHCPRelay:
	default:
		v.add(p+".dhcp.mode", "Unknown DHCP mode %q", d.Mode)
	}
	if d.Relays() {
		if len(d.Relay) == 0 {
			v.add(p+".dhcp.relay", "Enter the DHCP server's address")
		} else if len(d.Relay) > MaxDHCPRelay {
			v.add(p+".dhcp.relay", "At most %d DHCP servers", MaxDHCPRelay)
		}
		seen := map[netip.Addr]bool{}
		for _, s := range d.Relay {
			a, err := parsePlainAddr(s)
			switch {
			case err != nil || !a.Is4():
				v.add(p+".dhcp.relay", "%q is not an IPv4 address", s)
			case a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
				v.add(p+".dhcp.relay", "%s cannot be a DHCP server", s)
			case own[a]:
				v.add(p+".dhcp.relay", "%s is GateNova itself", s)
			case pfx.Masked().Contains(a):
				// Its devices reach it directly; relaying too would
				// answer every request twice.
				v.add(p+".dhcp.relay", "%s is on this network, so its devices reach it without a relay", s)
			case seen[a]:
				v.add(p+".dhcp.relay", "%s is listed twice", s)
			}
			seen[a] = true
		}
	}
	if len(d.Options) > MaxDHCPOptions {
		v.add(p+".dhcp.options", "At most %d options", MaxDHCPOptions)
	}
	codes := map[int]bool{}
	for j, o := range d.Options {
		op := fmt.Sprintf("%s.dhcp.options[%d]", p, j)
		if why := dhcpReserved(o.Code); why != "" {
			v.add(op+".code", "%s", why)
			continue
		}
		if codes[o.Code] {
			v.add(op+".code", "Option %d is listed twice", o.Code)
		}
		codes[o.Code] = true
		if want, ok := dhcpOptionTypes[o.Code]; ok && o.Type != want {
			v.add(op+".type", "Option %d takes %s", o.Code, dhcpTypeName[want])
			continue
		}
		if o.Type == "domains" && o.Code != 119 {
			v.add(op+".type", "Only option 119 takes a domain list")
			continue
		}
		if msg := dhcpValueErr(o); msg != "" {
			v.add(op+".value", "%s", msg)
		}
	}
}

var dhcpTypeName = map[string]string{"ip": "IPv4 addresses", "text": "text", "hex": "hex bytes", "domains": "domain names"}

// dhcpValueErr checks an option's value against its type: what goes on the
// wire must fit in one option (255 bytes) and say what was meant.
func dhcpValueErr(o DHCPOption) string {
	val := strings.TrimSpace(o.Value)
	if val == "" {
		return "Enter a value"
	}
	switch o.Type {
	case "ip":
		list := SplitList(val)
		if len(list) > 8 {
			return "At most 8 addresses"
		}
		for _, s := range list {
			if a, err := parsePlainAddr(s); err != nil || !a.Is4() {
				return fmt.Sprintf("%q is not an IPv4 address", s)
			}
		}
	case "text":
		if len(val) > 255 {
			return "At most 255 characters"
		}
		for _, r := range val {
			if r < 0x20 || r > 0x7e || r == '"' || r == '\\' {
				return "Use plain letters, digits and punctuation, without quotes or backslashes"
			}
		}
	case "hex":
		b, ok := HexBytes(val)
		if !ok {
			return "Enter hex bytes, e.g. 01:04:c0:a8:01:0a"
		}
		if len(b) > 255 {
			return "At most 255 bytes"
		}
	case "domains":
		list := SplitList(val)
		size := 0
		for _, s := range list {
			if !reDomain.MatchString(s) || strings.Contains(s, "..") {
				return fmt.Sprintf("%q is not a domain name", s)
			}
			size += len(s) + 2
		}
		if size > 255 {
			return "The list is too long for one option"
		}
	default:
		return fmt.Sprintf("Unknown option type %q", o.Type)
	}
	return ""
}
