// Package image holds the mkosi definition of the GateNova disk image.
// The tests check that the pieces built separately fit together.
package image

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// conf reads a systemd-style file into "Section.Key" -> value.
func conf(t *testing.T, path string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m, section := map[string]string{}, ""
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "[") {
			section = strings.Trim(l, "[]")
		} else if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(l, "#") {
			m[section+"."+k] = v
		}
	}
	return m
}

// systemd-repart writes one file per split partition and refuses two
// partitions with the same split name, so the build would fail at its
// last step; and the update file must be the one the release ships.
func TestSplitArtifactsMatchUpdates(t *testing.T) {
	files, _ := filepath.Glob("mkosi.repart/*.conf")
	if len(files) == 0 {
		t.Fatal("no partition definitions")
	}
	split := map[string]string{}
	var rootSplit []string
	for _, f := range files {
		c := conf(t, f)
		name, ok := c["Partition.SplitName"]
		if !ok {
			name = "%t" // repart's default
		}
		if name == "-" {
			continue
		}
		if name == "%t" {
			name = c["Partition.Type"] + "-x86-64"
		}
		if other, dup := split[name]; dup {
			t.Errorf("%s and %s both split to %q", f, other, name)
		}
		split[name] = f
		if c["Partition.Type"] == "root" {
			rootSplit = append(rootSplit, name)
		}
	}
	if len(rootSplit) != 1 {
		t.Fatalf("want exactly one root partition split out, got %v", rootSplit)
	}
	// make release-assets compresses gatenova_<v>.<split>.raw with xz
	// (systemd-pull writes a zstd file into the partition without unpacking
	// it) and ships it as gatenova-<v>.<split>.raw.xz.
	want := "gatenova-@v." + rootSplit[0] + ".raw.xz"
	if got := conf(t, "sysupdate.d/50-root.transfer")["Source.MatchPattern"]; got != want {
		t.Errorf("root update pattern %q, but the release ships %q", got, want)
	}
	mk, err := os.ReadFile("../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`gatenova_\$\(VERSION\)\.` + rootSplit[0] + `\.raw > build/release/gatenova-\$\(VERSION\)\.` + rootSplit[0] + `\.raw\.xz`).Match(mk) {
		t.Error("make release-assets does not produce the root update file")
	}
	if !strings.Contains(string(mk), "cp $(OUT)/gatenova_$(VERSION).efi build/release/gatenova-$(VERSION).efi") {
		t.Error("make release-assets does not ship the UKI")
	}
	if got := conf(t, "sysupdate.d/60-uki.transfer")["Source.MatchPattern"]; got != "gatenova-@v.efi" {
		t.Errorf("UKI update pattern %q, but the release ships gatenova-@v.efi", got)
	}
	// The upload file holds the very files the two transfers fetch, with
	// their own signed checksums; the agent accepts nothing else in it.
	if !strings.Contains(string(mk), "-cf build/release/gatenova-$(VERSION).update") ||
		!strings.Contains(string(mk), "gatenova-$(VERSION).root.raw.xz gatenova-$(VERSION).efi SHA256SUMS SHA256SUMS.gpg") {
		t.Error("make release-assets does not build gatenova-<version>.update from the update files")
	}
	if strings.Index(string(mk), "gatenova-$(VERSION).update") > strings.Index(string(mk), "sha256sum gatenova-$(VERSION).* > SHA256SUMS") {
		t.Error("gatenova-<version>.update must be made before the release's SHA256SUMS, which lists it")
	}
	// Every file of a release carries the same name, so SHA256SUMS covers them.
	for _, l := range strings.Split(string(mk), "\n") {
		if strings.Contains(l, "build/release/gatenova_") {
			t.Errorf("release file named with an underscore: %s", strings.TrimSpace(l))
		}
	}
}

// The boot entry installed with the image must carry the name sysupdate
// gives the entries it installs; otherwise sysupdate does not see the
// running version, and systemd-boot may keep starting the old entry.
func TestBootEntryNameMatchesUpdates(t *testing.T) {
	c := conf(t, "mkosi.conf")
	if c["Output.Output"] != "gatenova_%v" || c["Content.UnifiedKernelImageFormat"] != "%o" {
		t.Fatalf("Output=%q UnifiedKernelImageFormat=%q: the UKI would not be gatenova_<version>.efi",
			c["Output.Output"], c["Content.UnifiedKernelImageFormat"])
	}
	b, err := os.ReadFile("sysupdate.d/60-uki.transfer")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "gatenova_@v.efi") {
		t.Error("60-uki.transfer does not match gatenova_<version>.efi")
	}
}

// systemd-sysupdate comes with Debian's systemd-container, and it checks the
// signature of SHA256SUMS with gpg: without them an image cannot update.
func TestUpdateToolsInImage(t *testing.T) {
	b, err := os.ReadFile("mkosi.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range []string{"systemd-container", "gpg"} {
		if !regexp.MustCompile(`(?m)^\s+` + regexp.QuoteMeta(pkg) + `$`).Match(b) {
			t.Errorf("package %s is not in the image", pkg)
		}
	}
	mk, err := os.ReadFile("../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"etc/systemd/import-pubring.gpg", "--detach-sign -o build/release/SHA256SUMS.gpg"} {
		if !strings.Contains(string(mk), want) {
			t.Errorf("Makefile lacks %q", want)
		}
	}
}

// A hypervisor may ask for a shutdown through the guest agent, which runs
// /sbin/shutdown. Without systemd-sysv there is none: the host waits until
// its patience ends, then cuts the power.
func TestGuestAgentCanPowerOff(t *testing.T) {
	b, err := os.ReadFile("mkosi.conf")
	if err != nil {
		t.Fatal(err)
	}
	has := func(pkg string) bool {
		return regexp.MustCompile(`(?m)^\s+` + regexp.QuoteMeta(pkg) + `$`).Match(b)
	}
	if has("qemu-guest-agent") && !has("systemd-sysv") {
		t.Error("the guest agent is in the image, but not the shutdown command it runs (systemd-sysv)")
	}
}

// Nobody answers an emergency prompt on a router: the system reboots
// instead, so a new version that cannot start counts as a failed try.
func TestEmergencyReboots(t *testing.T) {
	b, err := os.ReadFile("mkosi.conf")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`systemd\.set_credential_binary=systemd\.unit-dropin\.emergency\.service:(\S+)`).FindSubmatch(b)
	if m == nil || !strings.Contains(string(b), " panic=10 ") && !strings.Contains(string(b), "=panic=10 ") {
		t.Fatal("kernel command line lacks the emergency drop-in or panic=10")
	}
	dropin, err := base64.StdEncoding.DecodeString(string(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dropin), "ExecStart=\n") || !strings.Contains(string(dropin), "systemctl reboot") {
		t.Errorf("drop-in does not replace the emergency shell with a reboot:\n%s", dropin)
	}
}

// The image ships the system slot only as large as its contents and lays
// out the full slots on first boot; the USB installer lays them out itself.
// All of these must agree on the slot size, or an update could find a slot
// too small for it.
func TestSlotSizesAgree(t *testing.T) {
	src, err := os.ReadFile("../internal/console/install.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`SlotSize = "(\w+)"`).FindSubmatch(src)
	if m == nil {
		t.Fatal("install.go has no SlotSize")
	}
	size := string(m[1])
	// Installing from the disc makes a new boot partition: the image's size.
	e := regexp.MustCompile(`ESPSize  = "(\w+)"`).FindSubmatch(src)
	if esp := conf(t, "mkosi.repart/00-esp.conf"); e == nil || esp["Partition.SizeMinBytes"] != string(e[1]) || esp["Partition.SizeMaxBytes"] != string(e[1]) {
		t.Errorf("install.go's ESPSize %q is not the image's boot partition size %q", e, esp["Partition.SizeMinBytes"])
	}

	build := conf(t, "mkosi.repart/10-root-a.conf")
	if build["Partition.Minimize"] != "best" || build["Partition.SizeMaxBytes"] != size {
		t.Errorf("built slot: Minimize=%q SizeMaxBytes=%q, want best and %s",
			build["Partition.Minimize"], build["Partition.SizeMaxBytes"], size)
	}
	var roots []string
	files, _ := filepath.Glob("mkosi.repart/*.conf")
	for _, f := range files {
		if conf(t, f)["Partition.Type"] == "root" {
			roots = append(roots, f)
		}
	}
	if len(roots) != 1 {
		t.Errorf("the image should ship one system slot, has %v", roots)
	}

	files, _ = filepath.Glob("mkosi.extra/usr/lib/repart.d/*.conf")
	var empty int
	roots = nil
	for _, f := range files {
		c := conf(t, f)
		if c["Partition.Type"] != "root" {
			continue
		}
		roots = append(roots, f)
		if c["Partition.SizeMinBytes"] != size || c["Partition.SizeMaxBytes"] != size {
			t.Errorf("%s: SizeMinBytes=%q SizeMaxBytes=%q, want %s", f,
				c["Partition.SizeMinBytes"], c["Partition.SizeMaxBytes"], size)
		}
		if _, ok := c["Partition.Format"]; ok {
			t.Errorf("%s: a system slot made on first boot must not be formatted", f)
		}
		if c["Partition.Label"] == "_empty" {
			empty++
		}
	}
	// The first definition matches the slot the image came with; the second
	// creates the empty one that sysupdate looks for.
	if len(roots) != 2 || empty != 1 || conf(t, roots[0])["Partition.Label"] != "" {
		t.Errorf("first boot should grow the shipped slot and add one _empty slot, have %v", roots)
	}
}

// Both installed systems and the ISO show systemd's [ OK ] boot progress
// instead of a blank screen, and the ISO boots into the guided installer by
// default while keeping a live mode entry.
func TestBootStatusAndISOInstallerEntries(t *testing.T) {
	mk, err := os.ReadFile("mkosi.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mk), "systemd.show_status=true") {
		t.Error("mkosi.conf should enable systemd.show_status=true so boot progress is visible")
	}
	iso, err := os.ReadFile("iso/mkiso.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"default install.conf", "gatenova.installer", "install.conf", "live.conf", "GNBOOT"} {
		if !strings.Contains(string(iso), want) {
			t.Errorf("iso/mkiso.sh lacks %q", want)
		}
	}
	if strings.Contains(string(iso), "RNBOOT") {
		t.Error("iso/mkiso.sh still uses legacy RNBOOT volume label")
	}
}

// The release is built only from tested code, with tools that cannot change
// under it: every action is pinned to a commit, mkosi to a commit, and the
// release runs the whole of CI (unit, kernel and network-namespace tests)
// before it builds.
func TestReleaseIsPinnedAndTested(t *testing.T) {
	pinned := regexp.MustCompile(`^\s*(?:-\s+)?uses:\s+[\w.-]+/[\w.-]+@[0-9a-f]{40}\s+# v\d`)
	for _, f := range []string{"../.github/workflows/ci.yml", "../.github/workflows/release.yml"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, "uses:") && !strings.Contains(l, "uses: ./") && !pinned.MatchString(l) {
				t.Errorf("%s:%d: not pinned to a commit: %s", f, i+1, strings.TrimSpace(l))
			}
			if strings.Contains(l, "github.com/systemd/mkosi@") && !regexp.MustCompile(`mkosi@[0-9a-f]{40}`).MatchString(l) {
				t.Errorf("%s:%d: mkosi not pinned to a commit", f, i+1)
			}
		}
	}
	ci, _ := os.ReadFile("../.github/workflows/ci.yml")
	rel, _ := os.ReadFile("../.github/workflows/release.yml")
	if !strings.Contains(string(ci), "workflow_call:") || !strings.Contains(string(rel), "uses: ./.github/workflows/ci.yml") || !strings.Contains(string(rel), "needs: ci") {
		t.Error("the release does not wait for CI")
	}
}
