package oui

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestLookup(t *testing.T) {
	for mac, want := range map[string]string{
		// Intel: old blocks, and four registered after July 2024.
		"00:02:b3:01:02:03": "Intel",
		"00:1b:21:01:02:03": "Intel",
		"a0:36:9f:01:02:03": "Intel",
		"dc:90:09:01:02:03": "Intel",
		"54:e4:ed:01:02:03": "Intel",
		"c4:ff:99:01:02:03": "Intel",
		"28:95:29:01:02:03": "Intel",

		"3c:22:fb:10:4a:20": "Apple",
		"00:66:dc:10:4a:20": "Apple",
		"b8:27:eb:aa:bb:cc": "Raspberry Pi",
		"00:11:32:12:34:56": "Synology",
		"04:f4:1c:12:34:56": "MikroTik",
		"1c:0b:8b:12:34:56": "Ubiquiti",
		"bc:24:11:aa:bb:cc": "Proxmox",
		"AC-1F-6B-01-02-03": "Supermicro",

		// Blocks that several makers share.
		"64:62:66:20:00:01": "Protectli",
		"64:62:66:2f:ff:ff": "Protectli",
		"f0:40:af:90:00:01": "Raspberry Pi",
		"00:1b:c5:00:01:02": "Converging",
		"00:1b:c5:00:11:02": "OpenRB.com, Direct SIA",

		// Software.
		"52:54:00:12:34:56": "QEMU/KVM",
		"00:15:5d:12:34:56": "Hyper-V",
		"08:00:27:12:34:56": "VirtualBox",
		"02:42:ac:11:00:02": "Docker",

		"02:11:22:33:44:55": Private,
		"da:a1:19:00:00:01": Private,
		"01:00:5e:00:00:01": "", // multicast
		"ff:ff:ff:ff:ff:ff": "",
		"not-a-mac":         "",
		"":                  "",
	} {
		if got := Lookup(mac); got != want {
			t.Errorf("Lookup(%q) = %q, want %q", mac, got, want)
		}
	}
}

func TestShorten(t *testing.T) {
	for raw, want := range map[string]string{
		"Intel Corporate":                         "Intel",
		"ASUSTek COMPUTER INC.":                   "ASUS",
		"Acme Networking Systems, Inc.":           "Acme Networking",
		"Cisco Systems, Inc":                      "Cisco",
		"Hangzhou Hikvision Digital Technology":   "Hikvision",
		"Private":                                 "",
		"IEEE Registration Authority":             "",
		"SHENZHEN BILIAN ELECTRONIC CO.，LTD":      "Shenzhen Bilian Electronic",
		"EKINOPS":                                 "EKINOPS",
		"3D Something (Shenzhen) Co., Ltd.":       "3D Something",
		"Renesas Electronics (Penang) Sdn. Bhd.":  "Renesas",
		"A Company With A Very Long Name Indeed":  "A Company With A Very Long",
		"San Francisco Wireless LLC":              "San Francisco Wireless",
		"Amdocs Limited":                          "Amdocs",
		"NEC UNIFIED SOLUTIONS NEDERLAND B.V.":    "NEC Unified Solutions",
		"SonoSite, Inc.":                          "SonoSite",
		"Motorola Mobility LLC, a Lenovo Company": "Motorola",
		"Hewlett Packard Enterprise":              "HPE",
		"Sony Interactive Entertainment Inc.":     "PlayStation",
	} {
		if got := Shorten(raw); got != want {
			t.Errorf("Shorten(%q) = %q, want %q", raw, got, want)
		}
	}
}

// The table is complete and every line of it can be found again.
func TestTable(t *testing.T) {
	line := regexp.MustCompile(`^[^\t]+\t(?:[0-9A-F]{6}|[0-9A-F]{7}|[0-9A-F]{9})(?: (?:[0-9A-F]{6}|[0-9A-F]{7}|[0-9A-F]{9}))*$`)
	if len(table) >= 1<<offsetBits {
		t.Fatalf("the table has %d bytes, more than its index can address", len(table))
	}
	lines := strings.Split(strings.TrimSuffix(table, "\n"), "\n")
	n := 0
	for i, l := range lines {
		if i == 0 && strings.HasPrefix(l, "# ") {
			continue
		}
		if !line.MatchString(l) {
			t.Fatalf("line %d is malformed: %.80q", i+1, l)
		}
		name, prefixes, _ := strings.Cut(l, "\t")
		if len([]rune(name)) > maxName {
			t.Errorf("%q is too long", name)
		}
		for _, p := range strings.Split(prefixes, " ") {
			n++
			if got := find(p); got != name {
				t.Fatalf("find(%s) = %q, want %q", p, got, name)
			}
		}
	}
	if n < 54000 || n != len(index()) {
		t.Errorf("%d prefixes in the table, %d in the index", n, len(index()))
	}
}

func TestNotices(t *testing.T) {
	v := regexp.MustCompile(`oui-data (\S+)\. `).FindStringSubmatch(table[:200])
	notices, err := os.ReadFile("../../THIRD_PARTY_NOTICES.md")
	if err != nil {
		t.Fatal(err)
	}
	if v == nil || !strings.Contains(string(notices), "| oui-data | "+v[1]+" |") {
		t.Errorf("THIRD_PARTY_NOTICES.md does not list oui-data %v", v)
	}
}

func BenchmarkLookup(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		Lookup("dc:90:09:01:02:03")
	}
}
