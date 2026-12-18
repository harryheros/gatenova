package agent

import (
	"fmt"
	"os/exec"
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
		info := a.UpdateInfo()
		if info.Supported != c.supported || info.Available != c.available {
			t.Errorf("%s: supported %v, available %q; want %v, %q", c.name, info.Supported, info.Available, c.supported, c.available)
		}
	}
}
