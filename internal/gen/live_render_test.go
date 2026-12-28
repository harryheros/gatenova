package gen

import (
	"testing"

	"gatenova/internal/config"
)

func TestLiveFirewallRender(t *testing.T) {
	c := config.Default([]string{"eth0", "eth1"})
	st := &NftState{WANNets4: []string{"192.0.2.0/24"}, WANNets6: []string{"2001:db8::/64"}}
	out, err := RenderWithNftState(c, st)
	if err != nil {
		t.Fatal(err)
	}
	if out.Components["nft"][0].Content != RenderNft(c, st) {
		t.Fatal("generated firewall lacks live WAN networks")
	}
}
