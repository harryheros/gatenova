package agent

import (
	"fmt"
	"runtime"
	"strconv"

	"gatenova/internal/gen"
)

func numCPU() int { return runtime.NumCPU() }

// applyQoS installs CAKE on each WAN: upload shaping on the WAN itself,
// download shaping on an IFB device fed by an ingress redirect. Shaping
// slightly below line rate keeps the queue in the router, where CAKE can
// keep latency low, instead of in the modem.
func (a *Agent) applyQoS(old, out *gen.Output) error {
	want := map[string]gen.QoSPlan{}
	for _, q := range out.QoS {
		want[q.IfName] = q
	}
	if old != nil {
		for _, q := range old.QoS {
			if n, ok := want[q.IfName]; !ok || n.IFB != q.IFB {
				removeCake(a.sys, q)
			}
		}
	}
	var firstErr error
	for _, q := range out.QoS {
		if ifindex(q.IfName) == 0 && !a.sys.DryRun() {
			continue // PPP not up yet; Health applies it when the session starts
		}
		if err := applyCake(a.sys, q); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func applyCake(sys System, q gen.QoSPlan) error {
	up := strconv.Itoa(q.UploadMbps) + "mbit"
	down := strconv.Itoa(q.DownloadMbps) + "mbit"
	steps := [][]string{
		{"tc", "qdisc", "replace", "dev", q.IfName, "root", "cake", "bandwidth", up, "besteffort", "dual-srchost", "nat", "ethernet"},
		{"ip", "link", "add", q.IFB, "type", "ifb"}, // may already exist
		{"ip", "link", "set", q.IFB, "up"},
		{"tc", "qdisc", "replace", "dev", q.IFB, "root", "cake", "bandwidth", down, "besteffort", "dual-dsthost", "nat", "ingress", "ethernet"},
		{"tc", "qdisc", "replace", "dev", q.IfName, "handle", "ffff:", "ingress"},
		{"tc", "filter", "replace", "dev", q.IfName, "parent", "ffff:", "protocol", "all", "prio", "10", "matchall", "action", "mirred", "egress", "redirect", "dev", q.IFB},
	}
	for i, s := range steps {
		if _, err := sys.Run(s[0], s[1:]...); err != nil && i != 1 {
			return fmt.Errorf("qos on %s: %w", q.IfName, err)
		}
	}
	return nil
}

func removeCake(sys System, q gen.QoSPlan) {
	_, _ = sys.Run("tc", "qdisc", "del", "dev", q.IfName, "root")
	_, _ = sys.Run("tc", "qdisc", "del", "dev", q.IfName, "ingress")
	_, _ = sys.Run("ip", "link", "del", q.IFB)
}
