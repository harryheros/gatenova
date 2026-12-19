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
	if b := installerBanner("1.0.0"); !strings.Contains(b, "GateNova 1.0.0") {
		t.Errorf("installer banner %q does not name the version", b)
	}
	var menu []string
	for _, it := range installerWelcomeItems() {
		menu = append(menu, it.Label+" "+it.Detail)
	}
	w := strings.Join(append(menu, stripANSI(strings.Join(installerWelcomeLines(), "\n"))), "\n")
	for _, want := range []string{"Install GateNova", "Live Run without installing; nothing is saved"} {
		if !strings.Contains(w, want) {
			t.Errorf("the welcome screen is missing %q:\n%s", want, w)
		}
	}
	for _, jargon := range []string{"erofs", "A/B", "in memory"} {
		if strings.Contains(w, jargon) {
			t.Errorf("installerWelcomeLines says %q, which means nothing to someone installing", jargon)
		}
	}
}

// An "8 GB" disk as sold (8,000,000,000 bytes) is enough, as the README says.
func TestEightGBDiskIsATarget(t *testing.T) {
	devs := []blockDev{{Name: "sda", Type: "disk", Size: 8_000_000_000}, {Name: "sdb", Type: "disk", Size: 7_900_000_000}}
	got := targets(devs, source{})
	if len(got) != 1 || got[0].Name != "sda" {
		t.Errorf("targets = %v", got)
	}
}

// Dialog status text stays calm and legible without loud background bands
// or bold+black (which turns washed-out gray on Linux tty1 VGA consoles).
func TestDialogTextColoursReadable(t *testing.T) {
	for name, s := range map[string]string{"muted": dlgMuted("x"), "red": dlgRed("x"), "green": dlgGreen("x"),
		"progress": strings.Join(progressLinesDialog([]progressStep{{Label: "a", State: stepDone}, {Label: "b", State: stepFailed}, {Label: "c"}}, 0, 0), "\n")} {
		for _, bad := range []string{bgRed, bgGreen, fgBlueDark + bold, fgBlack + bold} {
			if strings.Contains(s, bad) {
				t.Errorf("%s uses an overly loud or broken colour on the gray dialog: %q", name, s)
			}
		}
	}
}

// Disk sizes are shown in GiB, as Proxmox, VMware and Hyper-V count them:
// a 12 GiB virtual disk (12,884,901,888 bytes) once showed as "12.9 GB".
func TestDiskSizeInGiB(t *testing.T) {
	for b, want := range map[int64]string{
		12 << 30:        "12.0 GiB",
		8 << 30:         "8.0 GiB",
		MinDisk:         "7.5 GiB",
		128_000_000_000: "119.2 GiB",
	} {
		if got := gib(b); got != want {
			t.Errorf("gib(%d) = %q, want %q", b, got, want)
		}
	}
}
