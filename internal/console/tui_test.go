package console

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"gatenova/internal/agent"
)

// A serial console reports its size as "0 0"; that used to panic the menu.
func TestSizeOfSerialConsole(t *testing.T) {
	for _, c := range []struct {
		out        string
		rows, cols int
	}{{"0 0\n", 24, 80}, {"", 24, 80}, {"50 132\n", 50, 132}, {"40 0\n", 40, 80}} {
		if r, k := parseSize(c.out); r != c.rows || k != c.cols {
			t.Errorf("parseSize(%q) = %d, %d; want %d, %d", c.out, r, k, c.rows, c.cols)
		}
	}
}

func TestFrameNarrowTerminal(t *testing.T) {
	for _, cols := range []int{0, 1, 5, 20, 80} {
		s := frameSized(24, cols, "Title", []string{"a long line of body text"})
		if s == "" {
			t.Errorf("empty frame at %d columns", cols)
		}
		if cols >= 40 && !strings.Contains(stripANSI(s), "GateNova") {
			t.Errorf("frame header does not brand GateNova: %s", stripANSI(s))
		}
	}
}

func TestProgressLines(t *testing.T) {
	steps := []progressStep{
		{Label: "Prepare", State: stepDone},
		{Label: "Write disk", State: stepRunning},
		{Label: "Sync", State: stepPending},
	}
	out := stripANSI(strings.Join(progressLines(steps, 1, 12*time.Second, 40), "\n"))
	for _, want := range []string{"[  OK  ] Prepare", "[  -   ] Write disk", "[      ] Sync", "00:12", " 40%"} {
		if !strings.Contains(out, want) {
			t.Errorf("progressLines missing %q:\n%s", want, out)
		}
	}
}

// The bar shows what the number says in one piece, without gaps or dots.
func TestProgressBar(t *testing.T) {
	last := -1.0
	for pct := 0.0; pct <= 100; pct += 0.5 {
		bar := progressBar(pct, 34)
		plain := stripANSI(bar)
		if visLen(plain) != 34 || strings.Trim(plain, "█▌") != "" || strings.Count(plain, "▌") > 1 {
			t.Fatalf("%.1f%%: %q", pct, plain)
		}
		_, rest, _ := strings.Cut(bar, fgBlueDark)
		blue, _, _ := strings.Cut(rest, esc)
		filled := float64(strings.Count(blue, "█"))
		if strings.Contains(plain, "▌") {
			filled += 0.5
		}
		if filled < last || filled-last > 0.5 && last >= 0 || filled > pct*34/100 || filled < pct*34/100-0.5 {
			t.Errorf("%.1f%%: %.1f of 34 filled after %.1f", pct, filled, last)
		}
		last = filled
	}
	if last != 34 {
		t.Errorf("at the end %.1f of 34 are filled", last)
	}
}

func TestConsoleDashboardLayoutFits80x25(t *testing.T) {
	st := &agent.Status{
		System: agent.SystemInfo{
			Hostname:  "gatenova",
			Version:   "1.0.0",
			UptimeSec: 2*86400 + 14*3600 + 32*60,
			CPUPct:    18,
			MemUsed:   1360 << 20,
			MemTotal:  4096 << 20,
			Conntrack: 1834,
			TempC:     48,
		},
		WANs: []agent.WANStatus{{
			Name: "Fiber", IfName: "enp1s0", State: "up", IPv4: "203.0.113.45",
			LatencyMs: 12.4, RxBps: 48e6, TxBps: 12e6,
		}},
		LANs: []agent.LANStatus{{
			Name: "LAN", IfName: "br-lan", DHCP: true, Address: "192.168.1.1/24",
			RxBps: 12e6, TxBps: 48e6,
		}},
		Devices:  agent.DevCount{Online: 12, Total: 24},
		Firewall: agent.FirewallInfo{Rules: 42},
		DNS:      agent.DNSInfo{Encrypted: &agent.EncryptedInfo{State: "ok"}},
		Health:   agent.HealthSummary{Level: agent.HealthOK},
	}
	w := frameWidth(80)
	hdr := formatStatusLines(st, "1.0.0", false, w-2)
	body := append([]string{}, hdr...)
	body = append(body, boxSep)
	for i := 1; i <= 8; i++ {
		body = append(body, "  "+string(rune('0'+i))+"  Menu item")
	}
	body = append(body, boxSep, "↑↓ Move   Enter Select   1-8 Shortcut")
	rendered := stripANSI(frameSized(25, 80, "Console", body))
	var boxLines []string
	for _, l := range strings.Split(rendered, "\n") {
		tr := strings.TrimSpace(l)
		if tr == "" {
			continue
		}
		boxLines = append(boxLines, tr)
		if got := visLen(tr); got != w+2 {
			t.Errorf("misaligned box row (width %d, want %d): %q", got, w+2, tr)
		}
	}
	if len(boxLines) > 25 {
		t.Errorf("console box has %d rows, exceeds 25-row VGA console:\n%s", len(boxLines), strings.Join(boxLines, "\n"))
	}
	joined := strings.Join(boxLines, "\n")
	for _, want := range []string{"GateNova", "[ OK ] Healthy", "CPU 18%", "MEM 33%", "WAN", "203.0.113.45", "LAN", "https://192.168.1.1", "DNS Encrypted"} {
		if !strings.Contains(joined, want) {
			t.Errorf("console output missing %q:\n%s", want, joined)
		}
	}
	t.Logf("\n%s", joined)
}

func TestZeroFlickerAnd16ColorVGA(t *testing.T) {
	body := []string{"Target disk: /dev/vda", "", dlgRed("WARNING: All data will be erased.")}
	first := dialogFrameSized(25, 80, "GateNova 1.0.0 Installer", "Confirm Installation", body, "←→ Switch", true)
	update := dialogFrameSized(25, 80, "GateNova 1.0.0 Installer", "Confirm Installation", body, "←→ Switch", false)
	if !strings.Contains(first, "\033[2J") {
		t.Error("first dialog draw should clear screen")
	}
	if strings.Contains(update, "\033[2J") || strings.Contains(update, "\033[3J") {
		t.Error("in-place dialog update must not send full-screen clear (causes flicker)")
	}
	if !strings.HasPrefix(update, home) {
		t.Error("in-place dialog update should jump cursor home")
	}
	for _, out := range []string{first, update, frameSizedMode(25, 80, "Console", []string{"hello"}, false)} {
		if strings.Contains(out, "38;5;") || strings.Contains(out, "48;5;") {
			t.Errorf("frame emitted 256-color ANSI code which breaks on Linux tty1")
		}
	}
	darkUpdate := frameSizedMode(25, 80, "Console", []string{"hello"}, false)
	if strings.Contains(darkUpdate, "\033[2J") || strings.Contains(darkUpdate, "\033[3J") {
		t.Error("in-place dark console update must not send full-screen clear")
	}
	plainRows := strings.Split(stripANSI(update), "\n")
	if len(plainRows) != 25 {
		t.Fatalf("dialog frame rows = %d, want 25", len(plainRows))
	}
	for i, r := range plainRows {
		if visLen(r) != 80 {
			t.Errorf("dialog row %d width = %d, want 80: %q", i, visLen(r), r)
		}
	}
}

func TestHorizontalButtons(t *testing.T) {
	btns := []button{{Label: "Back"}, {Label: "Erase /dev/vda and install", Danger: true}}
	backSel := formatButtonRow(btns, 0, 62, false)
	eraseSel := formatButtonRow(btns, 1, 62, false)
	if !strings.Contains(backSel, bgBlue) || strings.Contains(backSel, bgRed) {
		t.Errorf("Back focus should use blue highlight, not red: %q", backSel)
	}
	if !strings.Contains(eraseSel, bgRed) {
		t.Errorf("Danger button focus should use red highlight: %q", eraseSel)
	}
	if plain := stripANSI(eraseSel); !strings.Contains(plain, "< Back >") || !strings.Contains(plain, "< Erase /dev/vda and install >") {
		t.Errorf("unexpected button row text: %q", plain)
	}
}

func TestWideConsole(t *testing.T) {
	t.Setenv("GATENOVA_SSH", "1")
	st := &agent.Status{
		System:   agent.SystemInfo{Hostname: "gatenova", Version: "1.2.0", UptimeSec: 2*86400 + 14*3600, CPUPct: 18, MemUsed: 1360 << 20, MemTotal: 4096 << 20, Conntrack: 1834},
		WANs:     []agent.WANStatus{{Name: "Fiber", IfName: "enp1s0", State: "up", IPv4: "203.0.113.45", LatencyMs: 4.4, RxBps: 82e6, TxBps: 11e6}},
		LANs:     []agent.LANStatus{{Name: "LAN", IfName: "br-lan", DHCP: true, Address: "192.168.1.1/24", RxBps: 11e6, TxBps: 82e6}},
		Devices:  agent.DevCount{Online: 12, Total: 14},
		Firewall: agent.FirewallInfo{Rules: 14},
		QoS:      agent.QoSInfo{Enabled: true},
		IPv6:     agent.IPv6Info{Enabled: true},
		DNS:      agent.DNSInfo{Encrypted: &agent.EncryptedInfo{State: "ok"}},
		Health:   agent.HealthSummary{Level: agent.HealthOK},
	}
	w := frameWidth(116)
	hdr := formatStatusLines(st, "1.2.0", false, w-2)
	rendered := stripANSI(frameSized(30, 116, "v1.2.0 · Console", hdr))
	for _, want := range []string{"╭", "Network Interfaces", "System Information", "1.8k", "https://192.168.1.1"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("wide console missing %q:\n%s", want, rendered)
		}
	}
}

func TestDHCPRangeAndParseBound(t *testing.T) {
	p := netip.MustParsePrefix("192.168.1.1/24")
	s, e := dhcpRange(p)
	if s != "192.168.1.20" || e != "192.168.1.250" {
		t.Fatalf("dhcpRange(192.168.1.1/24) = %s..%s, want 192.168.1.20..192.168.1.250", s, e)
	}
	// Router sitting on .20 should shift the default start cleanly.
	s2, e2 := dhcpRange(netip.MustParsePrefix("192.168.1.20/24"))
	if s2 != "192.168.1.21" || e2 != "192.168.1.250" {
		t.Fatalf("dhcpRange(192.168.1.20/24) = %s..%s, want 192.168.1.21..192.168.1.250", s2, e2)
	}
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"", "192.168.1.20", true},
		{"10", "192.168.1.10", true},
		{"200", "192.168.1.200", true},
		{"192.168.1.50", "192.168.1.50", true},
		{"1", "", false},         // router IP
		{"0", "", false},         // network address
		{"255", "", false},       // broadcast
		{"10.0.0.5", "", false},  // outside subnet
		{"not-an-ip", "", false}, // invalid
	} {
		got, err := parseDHCPBound(tc.in, p, "192.168.1.20")
		if tc.ok && (err != nil || got.String() != tc.want) {
			t.Errorf("parseDHCPBound(%q) = %v, %v; want %s", tc.in, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Errorf("parseDHCPBound(%q) = %v; want error", tc.in, got)
		}
	}
}
