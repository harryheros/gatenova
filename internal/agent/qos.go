package agent

import (
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"sync"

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
	// Share one dump across unchanged WANs in this apply only.
	queues := sync.OnceValue(func() []queueState { return readQueues(a.sys) })
	for _, q := range out.QoS {
		if ifindex(q.IfName) == 0 && !a.sys.DryRun() {
			continue // PPP not up yet; Health applies it when the session starts
		}
		if old != nil && slices.Contains(old.QoS, q) && cakePresent(a.sys, q, queues()) {
			continue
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
	steps := []struct {
		may string // why the command may fail; "" = it must not
		cmd []string
	}{
		{"", []string{"tc", "qdisc", "replace", "dev", q.IfName, "root", "cake", "bandwidth", up, "besteffort", "dual-srchost", "nat", "ethernet"}},
		{"already there", []string{"ip", "link", "add", q.IFB, "type", "ifb"}},
		{"", []string{"ip", "link", "set", q.IFB, "up"}},
		{"", []string{"tc", "qdisc", "replace", "dev", q.IFB, "root", "cake", "bandwidth", down, "besteffort", "dual-dsthost", "nat", "ingress", "ethernet"}},
		{"", []string{"tc", "qdisc", "replace", "dev", q.IfName, "handle", "ffff:", "ingress"}},
		// The kernel does not replace a matchall filter ("File exists"), so
		// the one from an earlier apply goes first. Downloads pass unshaped
		// for that moment.
		{"none yet", []string{"tc", "filter", "del", "dev", q.IfName, "parent", "ffff:", "protocol", "all", "prio", "10"}},
		{"", []string{"tc", "filter", "add", "dev", q.IfName, "parent", "ffff:", "protocol", "all", "prio", "10", "matchall", "action", "mirred", "egress", "redirect", "dev", q.IFB}},
	}
	for _, s := range steps {
		if _, err := sys.Run(s.cmd[0], s.cmd[1:]...); err != nil && s.may == "" {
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

// Only decode options belonging to CAKE. Other queue types have their
// own option formats and may belong to unrelated interfaces.
type queueState struct {
	Dev, Kind, Handle string
	Root              bool
	Options           json.RawMessage
}

func readQueues(sys System) []queueState {
	data, err := sys.Run("tc", "-j", "qdisc", "show")
	var queues []queueState
	if err != nil || json.Unmarshal([]byte(data), &queues) != nil {
		return nil
	}
	return queues
}

func (s queueState) cake(mbps int, flow string, ingress bool) bool {
	var opts struct {
		Bandwidth          int64
		Flowmode, Diffserv string
		Nat                bool
		Ingress            *bool
	}
	// tc reports bandwidth in bytes per second.
	return s.Root && s.Kind == "cake" && json.Unmarshal(s.Options, &opts) == nil &&
		opts.Bandwidth == int64(mbps)*125000 && opts.Flowmode == flow &&
		opts.Diffserv == "besteffort" && opts.Nat && opts.Ingress != nil && *opts.Ingress == ingress
}

// Any missing or unreadable part takes the existing repair path.
func cakePresent(sys System, q gen.QoSPlan, queues []queueState) bool {
	var upload, download, ingress bool
	for _, s := range queues {
		switch s.Dev {
		case q.IfName:
			if s.Kind == "ingress" && s.Handle == "ffff:" {
				ingress = true
			}
			if s.cake(q.UploadMbps, "dual-srchost", false) {
				upload = true
			}
		case q.IFB:
			if s.cake(q.DownloadMbps, "dual-dsthost", true) {
				download = true
			}
		}
	}
	if !upload || !download || !ingress {
		return false
	}
	var links []struct {
		IfName   string
		Flags    []string
		LinkInfo struct {
			Kind string `json:"info_kind"`
		}
	}
	data, err := sys.Run("ip", "-j", "-d", "link", "show", "dev", q.IFB)
	if err != nil || json.Unmarshal([]byte(data), &links) != nil || len(links) != 1 ||
		links[0].IfName != q.IFB || links[0].LinkInfo.Kind != "ifb" || !slices.Contains(links[0].Flags, "UP") {
		return false
	}

	var filters []struct {
		Protocol, Kind string
		Pref, Chain    int
		Options        struct {
			Actions []struct {
				Kind, Direction string
				Action          string `json:"mirred_action"`
				Target          string `json:"to_dev"`
			}
		}
	}
	data, err = sys.Run("tc", "-j", "filter", "show", "dev", q.IfName, "parent", "ffff:")
	if err != nil || json.Unmarshal([]byte(data), &filters) != nil {
		return false
	}
	for _, f := range filters {
		if f.Kind != "matchall" || f.Protocol != "all" || f.Pref != 10 || f.Chain != 0 || len(f.Options.Actions) != 1 {
			continue
		}
		act := f.Options.Actions[0]
		if act.Kind == "mirred" && act.Direction == "egress" && act.Action == "redirect" && act.Target == q.IFB {
			return true
		}
	}
	return false
}
