package agent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// sysupdateSys answers systemd-sysupdate with fixed output, as the real
// program would, or fails to start it when the program is missing.
type sysupdateSys struct {
	*Dry
	out     string
	err     error
	missing bool
}

func (s sysupdateSys) Run(name string, args ...string) (string, error) {
	if name != "/usr/lib/systemd/systemd-sysupdate" {
		return s.Dry.Run(name, args...)
	}
	if s.missing {
		_, err := exec.Command("/nonexistent/systemd-sysupdate").Output()
		return "", fmt.Errorf("%s %v: %w: ", name, args, err)
	}
	return s.out, s.err
}

func (sysupdateSys) DryRun() bool { return false }

func TestUpdateInfo(t *testing.T) {
	for _, c := range []struct {
		name      string
		sys       sysupdateSys
		supported bool
		available string
	}{
		// systemd-sysupdate logs to stderr, which the agent reads together
		// with the version it prints.
		{"newer version", sysupdateSys{out: "Discovering installed instances…\nDiscovering available instances…\nDetermining installed update sets…\n1.0.1\n"}, true, "1.0.1"},
		{"up to date", sysupdateSys{out: "Discovering installed instances…\n", err: fmt.Errorf("exit status 1")}, true, ""},
		{"no sysupdate in the image", sysupdateSys{missing: true}, false, ""},
		{"garbage", sysupdateSys{out: "Failed to parse something\n"}, true, ""},
	} {
		c.sys.Dry = &Dry{Root: t.TempDir()}
		a := New(c.sys, "1.0.0")
		a.upd.installedFile = filepath.Join(t.TempDir(), "installed-version")
		a.upd.bootDirs = nil
		info := a.UpdateInfo()
		if info.Supported != c.supported || info.Available != c.available {
			t.Errorf("%s: supported %v, available %q; want %v, %q", c.name, info.Supported, info.Available, c.supported, c.available)
		}
	}
}

func TestInstalledUpdateDetectedAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	bootDir := filepath.Join(dir, "efi")
	if err := os.MkdirAll(bootDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Online update records the installed version and suppresses re-offering it.
	sys := sysupdateSys{Dry: &Dry{Root: dir}, out: "1.2.0\n"}
	a := New(sys, "1.1.0")
	a.upd.installedFile = filepath.Join(dir, "installed-version")
	a.upd.bootDirs = []string{bootDir}
	if _, err := a.InstallUpdate(); err != nil {
		t.Fatalf("InstallUpdate: %v", err)
	}
	info := a.UpdateInfo()
	if info.Installed != "1.2.0" || info.Available != "" {
		t.Fatalf("UpdateInfo after install = %+v, want installed=1.2.0 available=''", info)
	}

	// A fresh agent instance before reboot still sees the marker file.
	b := New(sys, "1.1.0")
	b.upd.installedFile = a.upd.installedFile
	b.upd.bootDirs = []string{bootDir}
	if got := b.installedUpdate(); got != "1.2.0" {
		t.Fatalf("fresh agent installedUpdate = %q, want 1.2.0", got)
	}

	// After rebooting into 1.2.0, the older marker is ignored.
	c := New(sys, "1.2.0")
	c.upd.installedFile = a.upd.installedFile
	c.upd.bootDirs = []string{bootDir}
	if got := c.installedUpdate(); got != "" {
		t.Fatalf("after reboot installedUpdate = %q, want empty", got)
	}

	// Even without a marker file, a newer UKI in EFI/Linux is detected.
	if err := os.WriteFile(filepath.Join(bootDir, "gatenova_1.3.0+3-0.efi"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	d := New(sys, "1.2.0")
	d.upd.installedFile = filepath.Join(dir, "missing-marker")
	d.upd.bootDirs = []string{bootDir}
	if got := d.installedUpdate(); got != "1.3.0" {
		t.Fatalf("UKI detection installedUpdate = %q, want 1.3.0", got)
	}

	// After three failed boots the boot loader went back to 1.2.0: 1.3.0
	// is not waiting for a reboot, and rebooting would not start it.
	if err := os.Rename(filepath.Join(bootDir, "gatenova_1.3.0+3-0.efi"), filepath.Join(bootDir, "gatenova_1.3.0+0-3.efi")); err != nil {
		t.Fatal(err)
	}
	if got := d.installedUpdate(); got != "" {
		t.Fatalf("a version that failed to start is reported as installed: %q", got)
	}
}
