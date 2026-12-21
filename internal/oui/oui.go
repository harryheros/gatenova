// Package oui names the maker of a network card from its MAC address, using
// the IEEE registry built into novad (vendors.txt).
package oui

import (
	_ "embed"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// vendors.txt is the whole IEEE registry with the names shortened, one maker
// per line: the name, a tab, and its prefixes in hex. A prefix has 6 digits,
// or 7 or 9 where the registry splits a block among several makers. It is
// written by "make oui".
//
//go:embed vendors.txt
var table string

// Private is what Lookup returns for a locally administered address: the
// random ones that phones and computers use on Wi-Fi, and virtual cards.
const Private = "Private MAC"

// unlisted are prefixes that identify software rather than a maker, or that
// the registry files under a name nobody would recognize.
var unlisted = map[string]string{
	"00155D": "Hyper-V",
	"00163E": "Xen",
	"0242AC": "Docker",
	"080027": "VirtualBox",
	"0A0027": "VirtualBox",
	"525400": "QEMU/KVM",
	"52544C": "Realtek",
	"ACDE48": "Apple",
}

// An index entry packs a prefix, its number of digits and the offset of its
// line in the table into one number, so that the whole registry takes under
// half a megabyte of memory. Entries sort by prefix, then digits.
const (
	offsetBits = 24
	digitsBits = 4
)

var index = sync.OnceValue(func() []uint64 {
	ix := make([]uint64, 0, strings.Count(table, " ")+strings.Count(table, "\n"))
	for start := 0; start < len(table); {
		line, _, _ := strings.Cut(table[start:], "\n")
		if _, prefixes, ok := strings.Cut(line, "\t"); ok && line[0] != '#' {
			for p := range strings.SplitSeq(prefixes, " ") {
				if k, ok := key(p); ok {
					ix = append(ix, k<<offsetBits|uint64(start))
				}
			}
		}
		start += len(line) + 1
	}
	slices.Sort(ix)
	return ix
})

func key(prefix string) (uint64, bool) {
	n, err := strconv.ParseUint(prefix, 16, 36)
	return n<<digitsBits | uint64(len(prefix)), err == nil
}

func find(prefix string) string {
	k, ok := key(prefix)
	if !ok {
		return ""
	}
	ix := index()
	i := sort.Search(len(ix), func(i int) bool { return ix[i]>>offsetBits >= k })
	if i == len(ix) || ix[i]>>offsetBits != k {
		return ""
	}
	name, _, _ := strings.Cut(table[ix[i]&(1<<offsetBits-1):], "\t")
	return name
}

// Lookup returns a short maker's name for a MAC address, Private for a
// locally administered one, or "" when the registry does not say.
func Lookup(mac string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) < 6 || hw[0]&0x01 != 0 { // not a card's own address
		return ""
	}
	digits := strings.ToUpper(strings.ReplaceAll(hw.String(), ":", ""))
	if v := unlisted[digits[:6]]; v != "" {
		return v
	}
	for _, n := range []int{9, 7, 6} {
		if v := find(digits[:n]); v != "" {
			return v
		}
	}
	if hw[0]&0x02 != 0 {
		return Private
	}
	return ""
}
