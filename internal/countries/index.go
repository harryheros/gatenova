package countries

import (
	"encoding/binary"
	"net/netip"
	"sort"
)

// Index finds the country an address block is registered in, for showing
// beside addresses (the firewall log). It holds every country's ranges in
// about 3 MiB.
type Index struct {
	v4 []span4
	v6 []span6
}

type span4 struct {
	lo, hi uint32
	cc     [2]byte
}

// span6 keeps the first 64 bits: registries delegate no IPv6 block
// smaller than that.
type span6 struct {
	lo, hi uint64
	cc     [2]byte
}

// documentation are the ranges set aside for examples (RFC 5737, RFC
// 3849), where IPNova puts its canaries. They are no country's.
var documentation = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// public is an address that a registry delegates to a country.
func public(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range documentation {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// NewIndex indexes the lists' countries. Prefixes that do not parse, and
// ranges that are not public, are left out.
func NewIndex(l *Lists) *Index {
	x := &Index{}
	for code, list := range l.V4 {
		cc := [2]byte{code[0], code[1]}
		for _, s := range list {
			p, err := netip.ParsePrefix(s)
			if err != nil || !p.Addr().Is4() || !public(p.Masked().Addr()) {
				continue
			}
			lo := binary.BigEndian.Uint32(p.Masked().Addr().AsSlice())
			x.v4 = append(x.v4, span4{lo, lo | uint32(1<<(32-p.Bits())-1), cc})
		}
	}
	for code, list := range l.V6 {
		cc := [2]byte{code[0], code[1]}
		for _, s := range list {
			p, err := netip.ParsePrefix(s)
			if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || !public(p.Masked().Addr()) {
				continue
			}
			b := p.Masked().Addr().As16()
			lo, hi := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[:8])
			if p.Bits() < 64 {
				hi = lo | (1<<(64-p.Bits()) - 1)
			}
			x.v6 = append(x.v6, span6{lo, hi, cc})
		}
	}
	sort.Slice(x.v4, func(i, j int) bool { return x.v4[i].lo < x.v4[j].lo })
	sort.Slice(x.v6, func(i, j int) bool { return x.v6[i].lo < x.v6[j].lo })
	return x
}

// Len is the number of ranges indexed.
func (x *Index) Len() int {
	if x == nil {
		return 0
	}
	return len(x.v4) + len(x.v6)
}

// Lookup returns the code of the country a is registered in, or "" when no
// list has it or it is not a public address.
func (x *Index) Lookup(a netip.Addr) string {
	a = a.Unmap()
	if x == nil || !public(a) {
		return ""
	}
	if a.Is4() {
		v := binary.BigEndian.Uint32(a.AsSlice())
		i := sort.Search(len(x.v4), func(i int) bool { return x.v4[i].lo > v }) - 1
		if i >= 0 && v <= x.v4[i].hi {
			return string(x.v4[i].cc[:])
		}
		return ""
	}
	b := a.As16()
	v := binary.BigEndian.Uint64(b[:8])
	i := sort.Search(len(x.v6), func(i int) bool { return x.v6[i].lo > v }) - 1
	if i >= 0 && v <= x.v6[i].hi {
		return string(x.v6[i].cc[:])
	}
	return ""
}
