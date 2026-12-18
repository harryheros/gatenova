package console

import (
	"strings"
	"testing"
)

// From a USB stick the boot partition and the running slot are copied
// block for block; from the installation disc the boot partition is made
// from its files and the slot from the system file on the disc.
func TestInstallSources(t *testing.T) {
	usb := repartDefinitions(source{disk: "sdb", esp: "/dev/sdb1"}, "1.1.0")
	if !strings.Contains(usb["00-esp.conf"], "CopyBlocks=/dev/sdb1") || !strings.Contains(usb["10-root-a.conf"], "CopyBlocks=auto") {
		t.Errorf("from a drive: %v", usb)
	}
	disc := repartDefinitions(source{espDir: Media + "/esp", root: Media + "/root.erofs"}, "1.1.0")
	esp := disc["00-esp.conf"]
	for _, want := range []string{"Type=esp", "Format=vfat", "CopyFiles=" + Media + "/esp:/", "SizeMinBytes=" + ESPSize, "SizeMaxBytes=" + ESPSize} {
		if !strings.Contains(esp, want) {
			t.Errorf("boot partition from the disc lacks %q:\n%s", want, esp)
		}
	}
	if strings.Contains(esp, "CopyBlocks") {
		t.Error("boot partition from the disc copies blocks")
	}
	for _, d := range []map[string]string{usb, disc} {
		a, b := d["10-root-a.conf"], d["11-root-b.conf"]
		if !strings.Contains(a, "Label=gatenova_1.1.0\n") || !strings.Contains(a, "SizeMinBytes="+SlotSize) ||
			!strings.Contains(b, "Label=_empty\n") || !strings.Contains(b, "SizeMaxBytes="+SlotSize) {
			t.Errorf("slots: %q %q", a, b)
		}
	}
	if !strings.Contains(disc["10-root-a.conf"], "CopyBlocks="+Media+"/root.erofs\n") {
		t.Error("slot from the disc does not copy the system file")
	}
}

// The installer never offers the drive it runs from, CD drives or loop
// devices, nor disks too small for two slots and settings.
func TestInstallTargets(t *testing.T) {
	devs := []blockDev{
		{Name: "sda", Type: "disk", Size: 32 << 30},
		{Name: "sdb", Type: "disk", Size: 16 << 30},
		{Name: "sdc", Type: "disk", Size: 4 << 30},
		{Name: "sr0", Type: "rom", Size: 1 << 30},
		{Name: "loop0", Type: "loop", Size: 300 << 20},
		{Name: "zram0", Type: "disk", Size: 16 << 30},
	}
	var got []string
	for _, d := range targets(devs, source{disk: "sdb"}) {
		got = append(got, d.Name)
	}
	if strings.Join(got, ",") != "sda" {
		t.Errorf("targets from sdb: %v", got)
	}
	got = nil
	for _, d := range targets(devs, source{}) {
		got = append(got, d.Name)
	}
	if strings.Join(got, ",") != "sda,sdb" {
		t.Errorf("targets from the disc: %v", got)
	}
}

func TestLastOutputLineAndWelcome(t *testing.T) {
	if got := lastOutputLine("line one\n  line two  \n\n"); got != "line two" {
		t.Errorf("lastOutputLine = %q, want %q", got, "line two")
	}
	w := stripANSI(strings.Join(installerWelcomeLines("1.0.0"), "\n"))
	for _, want := range []string{"GateNova 1.0.0", "Select Install", "erofs"} {
		if !strings.Contains(w, want) {
			t.Errorf("installerWelcomeLines missing %q:\n%s", want, w)
		}
	}
}
