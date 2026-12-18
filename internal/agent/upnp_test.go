package agent

import (
	"strings"
	"testing"

	"gatenova/internal/gen"
)

func TestParseUPnPLeases(t *testing.T) {
	got := parseUPnPLeases("TCP:9000:192.168.1.50:80:1765530000:Xbox Live\nUDP:3074:192.168.1.51:3074:0:\nbroken line\n")
	if len(got) != 2 || got[0].Protocol != "TCP" || got[0].ExternalPort != 9000 || got[0].Target != "192.168.1.50:80" || got[0].Description != "Xbox Live" {
		t.Fatalf("leases = %+v", got)
	}
	if got[1].Description != "" || got[1].Expires != 0 {
		t.Errorf("lease 1 = %+v", got[1])
	}
}

// Turning UPnP on loads its table and starts miniupnpd; turning it off
// stops the daemon and removes every mapping with the table.
func TestUPnPApplyAndRemove(t *testing.T) {
	a, d := newDry(t)
	cand := a.running.Clone()
	cand.UPnP.Enabled, cand.UPnP.WAN, cand.UPnP.LANs = true, cand.WANs[0].ID, []string{cand.LANs[0].ID}
	if err := a.SetCandidate(cand); err != nil {
		t.Fatal(err)
	}
	d.Log = nil
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	log := strings.Join(d.Log, "\n")
	for _, want := range []string{"nft -f " + gen.UPnPNftPath, "systemctl restart gatenova-upnp.service"} {
		if !strings.Contains(log, want) {
			t.Errorf("enable: missing %q in\n%s", want, log)
		}
	}
	cand = a.running.Clone()
	cand.UPnP.Enabled = false
	if err := a.SetCandidate(cand); err != nil {
		t.Fatal(err)
	}
	d.Log = nil
	if _, err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	log = strings.Join(d.Log, "\n")
	for _, want := range []string{"systemctl stop gatenova-upnp.service", "nft delete table inet " + gen.UPnPTable} {
		if !strings.Contains(log, want) {
			t.Errorf("disable: missing %q in\n%s", want, log)
		}
	}
}
