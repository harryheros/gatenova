package agent

import (
	"errors"
	"strings"
	"testing"
)

// tcKernel answers tc as Linux does: a matchall filter cannot be replaced,
// only removed and added again.
type tcKernel struct {
	*Dry
	filter map[string]bool // device -> the redirect to its IFB is there
}

func (s *tcKernel) Run(name string, args ...string) (string, error) {
	line := strings.Join(args, " ")
	if name == "tc" {
		dev := ""
		for i, a := range args {
			if a == "dev" && dev == "" {
				dev = args[i+1]
			}
		}
		switch {
		case strings.HasPrefix(line, "filter del"):
			if !s.filter[dev] {
				return "", errors.New("exit status 2: RTNETLINK answers: No such file or directory")
			}
			s.filter[dev] = false
		case strings.HasPrefix(line, "filter add"), strings.HasPrefix(line, "filter replace"):
			if s.filter[dev] {
				return "", errors.New("exit status 2: RTNETLINK answers: File exists")
			}
			s.filter[dev] = true
		case strings.HasPrefix(line, "qdisc del") && strings.HasSuffix(line, "ingress"):
			s.filter[dev] = false
		}
	}
	return s.Dry.Run(name, args...)
}

// Shaping that is on takes a new speed, and stays as it is, without a
// warning, when something else changes.
func TestShapingAppliedAgain(t *testing.T) {
	a, d := newDry(t)
	k := &tcKernel{Dry: d, filter: map[string]bool{}}
	a.sys = k
	c := withQoS(a.State().Running)
	dev := c.WANs[0].IfName()
	apply := func(what string) {
		t.Helper()
		if err := a.SetCandidate(c); err != nil {
			t.Fatal(err)
		}
		res, err := a.Apply()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if res.Confirm != nil {
			if err := a.Confirm(); err != nil {
				t.Fatal(err)
			}
		}
		if w := a.State().RecoveryWarning; w != "" || hasEvent(a, LevelWarn, "Traffic shaping") {
			t.Errorf("%s: warned %q", what, w)
		}
		if k.filter[dev] != c.WANs[0].QoS.Enabled {
			t.Errorf("%s: download shaping on = %v", what, k.filter[dev])
		}
		c = a.State().Running.Clone()
	}
	apply("on")
	c.DNS.Upstream, c.DNS.Servers = "custom", []string{"9.9.9.9"}
	apply("another setting")
	c.WANs[0].QoS.DownloadMbps, c.WANs[0].QoS.UploadMbps = 400, 40
	apply("new speed")
	if err := a.Reapply("admin"); err != nil || a.State().RecoveryWarning != "" || !k.filter[dev] {
		t.Errorf("reapply: %v, warned %q", err, a.State().RecoveryWarning)
	}
	c.WANs[0].QoS.Enabled = false
	apply("off")
}
