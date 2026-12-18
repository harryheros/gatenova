package agent

import (
	"strconv"
	"strings"

	"gatenova/internal/gen"
)

// UPnPMapping is one port a device opened through UPnP or NAT-PMP.
type UPnPMapping struct {
	Protocol     string `json:"protocol"`
	ExternalPort int    `json:"external_port"`
	Target       string `json:"target"`
	Description  string `json:"description"`
	Expires      int64  `json:"expires"` // unix seconds, 0 = until removed
}

// parseUPnPLeases reads miniupnpd's lease file:
// PROTO:EXTPORT:INTADDR:INTPORT:EXPIRES:DESCRIPTION
func parseUPnPLeases(s string) []UPnPMapping {
	out := []UPnPMapping{}
	for _, l := range strings.Split(s, "\n") {
		f := strings.SplitN(strings.TrimSpace(l), ":", 6)
		if len(f) != 6 {
			continue
		}
		ext, err1 := strconv.Atoi(f[1])
		_, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		exp, _ := strconv.ParseInt(f[4], 10, 64)
		out = append(out, UPnPMapping{Protocol: f[0], ExternalPort: ext, Target: f[2] + ":" + f[3], Description: f[5], Expires: exp})
	}
	return out
}

// UPnPMappings lists the ports devices have opened right now.
func (a *Agent) UPnPMappings() []UPnPMapping {
	a.mu.Lock()
	on := a.running.UPnP.Enabled
	a.mu.Unlock()
	if !on {
		return []UPnPMapping{}
	}
	if a.sys.DryRun() {
		return []UPnPMapping{{Protocol: "UDP", ExternalPort: 3074, Target: "192.168.1.118:3074", Description: "Xbox"}}
	}
	b, err := a.sys.ReadFile(gen.UPnPLeases)
	if err != nil {
		return []UPnPMapping{}
	}
	return parseUPnPLeases(string(b))
}
