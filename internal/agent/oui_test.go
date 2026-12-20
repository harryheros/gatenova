package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLookupVendor(t *testing.T) {
	for mac, want := range map[string]string{
		"3c:22:fb:10:4a:20": "Apple",
		"b8:27:eb:aa:bb:cc": "Raspberry Pi",
		"00:11:32:12:34:56": "Synology",
		"52:54:00:12:34:56": "QEMU/KVM",
		"bc:24:11:aa:bb:cc": "Proxmox",
		"02:11:22:33:44:55": "Private MAC", // locally administered, not in OUI table
		"da:a1:19:00:00:01": "Private MAC",
		"01:00:5e:00:00:01": "", // multicast
		"not-a-mac":         "",
	} {
		if got := LookupVendor(mac); got != want {
			t.Errorf("LookupVendor(%q) = %q, want %q", mac, got, want)
		}
	}
}

func TestParseOUITextFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "oui.txt")
	sample := `
3C-22-FB   (hex)		Apple, Inc.
3C22FB     (base 16)		Apple, Inc.
				1 Infinite Loop

AA-BB-CC   (hex)		Acme Networking Systems, Inc.
AABBCC     (base 16)		Acme Networking Systems, Inc.
`
	if err := os.WriteFile(p, []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}
	m := parseOUITextFile(p)
	if m["3C22FB"] != "Apple" {
		t.Errorf("3C22FB = %q, want Apple", m["3C22FB"])
	}
	if m["AABBCC"] != "Acme Networking" {
		t.Errorf("AABBCC = %q, want Acme Networking", m["AABBCC"])
	}
}
