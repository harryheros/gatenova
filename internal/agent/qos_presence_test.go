package agent

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"gatenova/internal/gen"
)

// Model link loss independently of each queue and the redirect. tcKernel
// supplies the matchall add/delete semantics, including EEXIST.
type cakeKernel struct {
	*tcKernel
	gen.QoSPlan
	link, up, ingress bool
	upload, download  int
	target            string
	broken            string
	writes            int
}

func (k *cakeKernel) Run(name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	exists := errors.New("RTNETLINK answers: File exists")
	switch line {
	case "tc -j qdisc show":
		if k.broken == "error" {
			return "", errors.New("Cannot open rtnetlink")
		}
		if k.broken == "invalid" {
			return "[", nil
		}
		var rows []string
		add := func(dev, flow string, rate int, down bool) {
			if rate > 0 {
				rows = append(rows, fmt.Sprintf(`{"kind":"cake","handle":"8001:","dev":%q,"root":true,"options":{"bandwidth":%d,"diffserv":"besteffort","flowmode":%q,"nat":true,"ingress":%t,"overhead":38,"mpu":84}}`, dev, rate*125000, flow, down))
			}
		}
		add(k.IfName, "dual-srchost", k.upload, false)
		if k.link {
			add(k.IFB, "dual-dsthost", k.download, true)
		}
		if k.ingress {
			rows = append(rows, fmt.Sprintf(`{"kind":"ingress","handle":"ffff:","dev":%q,"parent":"ffff:fff1","options":{}}`, k.IfName))
		}
		return "[" + strings.Join(rows, ",") + "]", nil
	case "ip -j -d link show dev " + k.IFB:
		if !k.link {
			return "", errors.New("Device does not exist")
		}
		flags := `"BROADCAST"`
		if k.up {
			flags += `,"UP"`
		}
		return fmt.Sprintf(`[{"ifname":%q,"flags":[%s],"linkinfo":{"info_kind":"ifb"}}]`, k.IFB, flags), nil
	case "tc -j filter show dev " + k.IfName + " parent ffff:":
		if !k.filter[k.IfName] {
			return "[]", nil
		}
		return fmt.Sprintf(`[{"protocol":"all","pref":10,"kind":"matchall","chain":0},{"protocol":"all","pref":10,"kind":"matchall","chain":0,"options":{"handle":1,"actions":[{"order":1,"kind":"mirred","mirred_action":"redirect","direction":"egress","to_dev":%q}]}}]`, k.target), nil
	}
	k.writes++
	switch {
	case line == "ip link add "+k.IFB+" type ifb":
		if k.link {
			return "", exists
		}
		k.link = true
	case line == "ip link set "+k.IFB+" up":
		if !k.link {
			return "", errors.New("Cannot find device")
		}
		k.up = true
	case strings.HasPrefix(line, "tc qdisc replace dev "+k.IfName+" root cake"):
		_, err := fmt.Sscanf(args[7], "%dmbit", &k.upload)
		return "", err
	case strings.HasPrefix(line, "tc qdisc replace dev "+k.IFB+" root cake"):
		if !k.link {
			return "", errors.New("Cannot find device")
		}
		_, err := fmt.Sscanf(args[7], "%dmbit", &k.download)
		return "", err
	case strings.HasSuffix(line, "handle ffff: ingress"):
		k.ingress = true
	case strings.HasPrefix(line, "tc filter add"):
		if !k.ingress {
			return "", errors.New("Parent Qdisc doesn't exist")
		}
		k.target = args[len(args)-1]
	case strings.HasPrefix(line, "tc filter del"):
	default:
		return "", fmt.Errorf("unexpected command %s", line)
	}
	return k.tcKernel.Run(name, args...)
}

func TestKernelShaping(t *testing.T) {
	for _, fault := range []string{"intact", "reconnect", "missing IFB", "down", "upload only", "download only", "redirect", "wrong target", "rate", "no ingress", "error", "invalid", "speed change"} {
		t.Run(fault, func(t *testing.T) {
			q := gen.QoSPlan{IfName: "ppp-wan1", IFB: "ifb0", UploadMbps: 50, DownloadMbps: 500}
			k := &cakeKernel{tcKernel: &tcKernel{Dry: &Dry{}, filter: map[string]bool{}}, QoSPlan: q}
			a := &Agent{sys: k}
			out := &gen.Output{QoS: []gen.QoSPlan{q}}
			if err := a.applyQoS(nil, out); err != nil {
				t.Fatal(err)
			}
			old := &gen.Output{QoS: []gen.QoSPlan{q}}
			switch fault {
			case "reconnect":
				k.upload, k.ingress, k.filter[q.IfName] = 0, false, false
			case "missing IFB":
				k.link, k.up, k.download = false, false, 0
			case "down":
				k.up = false
			case "upload only":
				k.download = 0
			case "download only":
				k.upload = 0
			case "redirect":
				k.filter[q.IfName] = false
			case "wrong target":
				k.target = "ifb1"
			case "rate":
				k.download = 20
			case "no ingress":
				k.ingress, k.filter[q.IfName] = false, false
			case "error", "invalid":
				k.broken = fault
			case "speed change":
				out.QoS[0].UploadMbps = 80
			}
			k.writes = 0
			if err := a.applyQoS(old, out); err != nil {
				t.Fatal(err)
			}
			if (k.writes == 0) != (fault == "intact") || !k.link || !k.up || !k.ingress || !k.filter[q.IfName] || k.target != q.IFB || k.upload != out.QoS[0].UploadMbps || k.download != 500 {
				t.Errorf("inconsistent shaping: %+v", k)
			}
			k.broken = ""
			k.writes = 0
			if err := a.applyQoS(out, out); err != nil || k.writes != 0 {
				t.Errorf("intact shaper rewritten: writes=%d err=%v", k.writes, err)
			}
		})
	}
}
