// Package console is the text menu shown on the router's screen and the
// disk installer. It talks to the agent like the web UI does.
package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gatenova/internal/agent"
	"gatenova/internal/config"
)

const apiData = "/var/lib/gatenova-api"

type client struct{ h *http.Client }

func newClient(sock string) *client {
	return &client{h: &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}}}
}

func (c *client) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://agent"+path, body)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.h.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		var e struct {
			Error  string              `json:"error"`
			Fields []config.FieldError `json:"fields"`
		}
		_ = json.Unmarshal(b, &e)
		msg := e.Error
		for _, f := range e.Fields {
			msg += "\n  " + f.Path + ": " + f.Message
		}
		return fmt.Errorf("%s", msg)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// applyNow pushes a config and confirms it at once: at the console the
// administrator is physically present, so there is nothing to roll back to.
func (c *client) applyNow(cfg *config.Config) error {
	if err := c.do("PUT", "/v1/candidate", cfg, nil); err != nil {
		return err
	}
	var res agent.ApplyResult
	if err := c.do("POST", "/v1/apply", nil, &res); err != nil {
		if strings.Contains(err.Error(), "nothing to apply") {
			return nil
		}
		return err
	}
	if res.Confirm != nil {
		return c.do("POST", "/v1/confirm", nil, nil)
	}
	return nil
}

func Run(sock, version string) error {
	c := newClient(sock)
	overSSH := os.Getenv("GATENOVA_SSH") != ""
	if !overSSH {
		if virtualTerminal() {
			fmt.Print(ownColours) // in case the last run ended in the installer
		}
		largerFont()
		if InstallerMode() {
			if !runInstaller(version) {
				return nil
			}
		}
	}
	for {
		items := []item{
			{Label: "Assign interfaces", Detail: "Configure WAN and LAN ports"},
			{Label: "Set LAN IP address", Detail: "Change LAN IP & DHCP range"},
			{Label: "Reset sign-in", Detail: "Clear accounts & two-step auth"},
			{Label: "Install to disk", Detail: "Install GateNova to a drive"},
			{Label: "Reboot", Detail: "Restart GateNova"},
			{Label: "Power off", Detail: "Shut down safely"},
			{Label: "Shell", Detail: "Root shell for troubleshooting"},
			{Label: "Reset to factory defaults", Detail: "Erase all settings & reboot", Danger: true},
		}
		keys := "↑↓ Move   Enter Select   1-8 Shortcut   ? Help"
		modeTag := "Live 3s"
		if overSSH {
			items = append(items, item{Label: "Log out", Detail: "Close the SSH session"})
			keys = "↑↓ Move   Enter Select   1-9 Shortcut   ? Help"
			modeTag = "SSH: ON · Live 3s"
		}
		_, cols := termSize()
		inner := frameWidth(cols) - 2
		footer := splitRow(keys, modeTag, inner)
		header := func() []string {
			_, curCols := termSize()
			return statusLines(c, version, frameWidth(curCols)-2)
		}
		switch chooseLive("v"+version+"  ·  Console", header, items, footer, 3*time.Second) {
		case chooseEOF:
			return nil
		case chooseHlp:
			showConsoleHelp(version)
		case 0:
			assignInterfaces(c)
		case 1:
			setLANAddress(c)
		case 2:
			resetPassword()
		case 3:
			if err := Install(); err != nil {
				screen("Install", []string{red("Install failed: ") + err.Error()})
			}
		case 4:
			if confirmBox("Reboot", "Reboot GateNova?") {
				if err := exec.Command("systemctl", "reboot").Run(); err != nil {
					screen("Reboot", []string{red("Reboot failed: ") + err.Error()})
				}
			}
		case 5:
			if confirmBox("Power off", "Power off GateNova?") {
				if err := exec.Command("systemctl", "poweroff").Run(); err != nil {
					screen("Power off", []string{red("Power off failed: ") + err.Error()})
				}
			}
		case 6:
			runShell()
		case 7:
			factoryReset()
		case 8:
			fmt.Print("\x1b[0m\x1b[2J\x1b[H")
			return nil
		}
	}
}

// runShell gives a root shell on the console's terminal. Its error output
// goes to the terminal as well: the service sends the menu's own errors to
// the journal, and bash only acts as an interactive shell (prompt, line
// editing, error messages on screen) when its input and error output are
// both the terminal. Ctrl+C is caught here while the shell runs, so it stops
// a command in the shell instead of the menu.
func runShell() {
	leaveInstaller()
	fmt.Print(clear + showCur + "Root shell. Type exit to return to the menu.\n\n")
	sh := exec.Command("/bin/bash", "-l", "-i")
	sh.Stdin, sh.Stdout, sh.Stderr = os.Stdin, os.Stdout, os.Stdout
	// /root is on the read-only system: keep the history in memory only.
	sh.Env = append(os.Environ(), "HOME=/root", "USER=root", "LOGNAME=root", "SHELL=/bin/bash", "HISTFILE=")
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGQUIT, syscall.SIGTSTP)
	defer signal.Stop(sigs)
	_ = sh.Run()
}

func confirmBox(title, question string) bool {
	return chooseDarkButtons(title, []string{question}, []button{{Label: "No"}, {Label: "Yes", Danger: true}}, 0, "←→ Switch   Enter Confirm   Esc Cancel") == 1
}

func showConsoleHelp(version string) {
	screen("Console Help  ·  v"+version, []string{
		fgCyan + bold + "Navigation" + reset,
		"  ↑ / ↓ or j / k      Move selection",
		"  Enter or 1-9        Open selected action",
		"  Esc / q             Go back or cancel",
		"  ? or F1             Show this help screen",
		"",
		fgCyan + bold + "Recovery tools" + reset,
		"  1 Assign interfaces Rebind WAN and LAN ports after hardware changes",
		"  2 Set LAN IP        Change management address and DHCP pool",
		"  3 Reset sign-in     Clear accounts and two-step auth to regain access",
	})
}

func statusLines(c *client, version string, w int) []string {
	var st agent.Status
	if err := c.do("GET", "/v1/status", nil, &st); err != nil {
		return []string{
			splitRow(strong("GateNova "+version), yellow("[ .. ] Starting"), w),
			gray("Waiting for the GateNova agent to start ..."),
		}
	}
	return formatStatusLines(&st, version, Live(), w)
}

func formatStatusLines(st *agent.Status, version string, live bool, w int) []string {
	host := st.System.Hostname
	if host == "" {
		host = "gatenova"
	}
	healthBadge, worstTitle := consoleHealth(st.Health)
	leftID := healthBadge + gray("  "+host)
	if up := fmtUptime(st.System.UptimeSec); up != "" {
		leftID += gray("  Up " + up)
	}
	if live {
		leftID += "  " + yellow("[LIVE]")
	} else if st.UpdateInstalled != "" {
		leftID += "  " + green("[reboot → v"+st.UpdateInstalled+"]")
	} else if st.UpdateAvailable != "" {
		leftID += "  " + fgCyan + "[v" + st.UpdateAvailable + "]" + reset
	}

	// Compact, calm system telemetry on the right side of the status line:
	// white when healthy, yellow/red only under load.
	memPct := 0.0
	if st.System.MemTotal > 0 {
		memPct = float64(st.System.MemUsed) * 100 / float64(st.System.MemTotal)
	}
	fmtPct := func(pct float64) string {
		s := fmt.Sprintf("%.0f%%", pct)
		switch {
		case pct >= 90:
			return red(s)
		case pct >= 70:
			return yellow(s)
		default:
			return strong(s)
		}
	}
	var rightID string
	if w >= 92 {
		rightID = fmt.Sprintf("%s %s %s  %s %s %s  %s %s%s",
			fgDarkGray+"CPU"+reset, fmtPct(st.System.CPUPct), miniBar(st.System.CPUPct, 5),
			fgDarkGray+"MEM"+reset, fmtPct(memPct), miniBar(memPct, 5),
			fgDarkGray+"DEV"+reset, strong(fmt.Sprintf("%d", st.Devices.Online)), fgDarkGray+fmt.Sprintf("/%d", st.Devices.Total)+reset)
	} else {
		rightID = fmt.Sprintf("%s %s  %s %s  %s %s%s",
			fgDarkGray+"CPU"+reset, fmtPct(st.System.CPUPct),
			fgDarkGray+"MEM"+reset, fmtPct(memPct),
			fgDarkGray+"DEV"+reset, strong(fmt.Sprintf("%d", st.Devices.Online)), fgDarkGray+fmt.Sprintf("/%d", st.Devices.Total)+reset)
	}
	if st.System.TempC >= 85 {
		rightID += "  " + red(fmt.Sprintf("%.0fC", st.System.TempC))
	}

	lines := []string{splitRow(leftID, rightID, w)}
	if live {
		lines = append(lines, yellow("Settings are in memory only - choose 4 (Install to disk) to install."))
	} else if worstTitle != "" {
		if st.Health.Level == agent.HealthCritical {
			lines = append(lines, red("[!] "+worstTitle))
		} else {
			lines = append(lines, yellow("[!] "+worstTitle))
		}
	}

	if w >= 96 {
		// Wide terminal (SSH / large display): 2-column Network Interfaces + System Information.
		lines = append(lines, boxSep)
		rightW := 28
		leftW := w - rightW - 3 // 3 chars for " │ "
		leftCol := []string{
			fgCyan + bold + "Network Interfaces" + reset,
			fgDarkGray + fmt.Sprintf("%-4s %-8s %-6s %-4s %-16s %6s %6s %5s", "Role", "Name", "IfName", "Stat", "Address", "Lat", "↓Down", "↑Up") + reset,
		}
		maxW, maxL := 3, 2
		for i, wan := range st.WANs {
			if i >= maxW {
				leftCol = append(leftCol, gray(fmt.Sprintf(" +%d more WAN(s)", len(st.WANs)-maxW)))
				break
			}
			state := fgDarkGray + "OFF " + reset
			switch wan.State {
			case "up":
				state = green("UP  ")
			case "down":
				state = red("DOWN")
			case "connecting":
				state = yellow("INIT")
			}
			ip := wan.IPv4
			if ip == "" {
				ip = "-"
			}
			lat, down, up := "-", "-", "-"
			if wan.State == "up" {
				lat = fmt.Sprintf("%.1fms", wan.LatencyMs)
				down = fmtShortBps(wan.RxBps)
				up = fmtShortBps(wan.TxBps)
			}
			row := fmt.Sprintf("%s %s %s %s %s %s",
				strong("WAN "),
				gray(fmt.Sprintf("%-8s %-6s", trunc(wan.Name, 8), trunc(wan.IfName, 6))),
				state,
				strong(fmt.Sprintf("%-16s", trunc(ip, 16))),
				fgLightGray+fmt.Sprintf("%6s", lat)+reset,
				fgDarkGray+fmt.Sprintf("%6s %5s", down, up)+reset)
			leftCol = append(leftCol, row)
		}
		for i, lan := range st.LANs {
			if i >= maxL {
				leftCol = append(leftCol, gray(fmt.Sprintf(" +%d more LAN(s)", len(st.LANs)-maxL)))
				break
			}
			dhcp := fgDarkGray + "----" + reset
			if lan.DHCP || lan.Relay { // served here or relayed
				dhcp = green("DHCP")
			}
			down, up := "-", "-"
			if lan.RxBps > 0 || lan.TxBps > 0 {
				down = fmtShortBps(lan.RxBps)
				up = fmtShortBps(lan.TxBps)
			}
			row := fmt.Sprintf("%s %s %s %s %s %s",
				strong("LAN "),
				gray(fmt.Sprintf("%-8s %-6s", trunc(lan.Name, 8), trunc(lan.IfName, 6))),
				dhcp,
				strong(fmt.Sprintf("%-16s", trunc(lan.Address, 16))),
				fgDarkGray+"     -"+reset,
				fgDarkGray+fmt.Sprintf("%6s %5s", down, up)+reset)
			leftCol = append(leftCol, row)
		}

		dnsVal := gray("Standard")
		if st.DNS.Encrypted != nil && st.DNS.Encrypted.State == "ok" {
			dnsVal = green("Encrypted")
		}
		fwVal := strong(fmt.Sprintf("%d rules", st.Firewall.Rules))
		qosVal := gray("Disabled")
		if st.QoS.Enabled {
			qosVal = green("Enabled")
		}
		ipv6Val := gray("Disabled")
		if st.IPv6.Enabled {
			ipv6Val = green("Enabled")
		}
		rightCol := []string{
			fgCyan + bold + "System Information" + reset,
			fgDarkGray + "Version  " + reset + strong("v"+version),
			fgDarkGray + "DNS      " + reset + dnsVal,
			fgDarkGray + "Firewall " + reset + fwVal,
			fgDarkGray + "QoS      " + reset + qosVal,
			fgDarkGray + "IPv6     " + reset + ipv6Val,
		}
		if st.System.Conntrack > 0 {
			rightCol = append(rightCol, fgDarkGray+"States   "+reset+strong(fmtCompact(st.System.Conntrack)))
		}
		nRows := max(len(leftCol), len(rightCol))
		for i := 0; i < nRows; i++ {
			l, r := "", ""
			if i < len(leftCol) {
				l = leftCol[i]
			}
			if i < len(rightCol) {
				r = rightCol[i]
			}
			lines = append(lines, fit(l, leftW)+" "+fgCyanDark+"│"+reset+" "+fit(r, rightW))
		}
	} else {
		lines = append(lines, "")
		// Interfaces: calm hierarchy - white values, semantic green/red state, muted traffic.
		maxW, maxL := 3, 2
		for i, wan := range st.WANs {
			if i >= maxW {
				lines = append(lines, gray(fmt.Sprintf("  +%d more WAN(s)", len(st.WANs)-maxW)))
				break
			}
			state := fgDarkGray + "OFF " + reset
			switch wan.State {
			case "up":
				state = green("UP  ")
			case "down":
				state = red("DOWN")
			case "connecting":
				state = yellow("INIT")
			}
			ip := wan.IPv4
			if ip == "" {
				ip = "-"
			}
			right := ""
			if wan.State == "up" {
				right = fgDarkGray + fmt.Sprintf("%4.1fms  ↓%s ↑%s", wan.LatencyMs, fmtShortBps(wan.RxBps), fmtShortBps(wan.TxBps)) + reset
			}
			left := fmt.Sprintf("%s  %s %s  %s",
				strong("WAN"), gray(fmt.Sprintf("%-10s %-8s", trunc(wan.Name, 10), trunc(wan.IfName, 8))), state, strong(trunc(ip, 15)))
			lines = append(lines, splitRow(left, right, w))
		}
		for i, lan := range st.LANs {
			if i >= maxL {
				lines = append(lines, gray(fmt.Sprintf("  +%d more LAN(s)", len(st.LANs)-maxL)))
				break
			}
			dhcp := fgDarkGray + "----" + reset
			if lan.DHCP || lan.Relay { // served here or relayed
				dhcp = green("DHCP")
			}
			right := ""
			if lan.RxBps > 0 || lan.TxBps > 0 {
				right = fgDarkGray + fmt.Sprintf("↓%s ↑%s", fmtShortBps(lan.RxBps), fmtShortBps(lan.TxBps)) + reset
			}
			left := fmt.Sprintf("%s  %s %s  %s",
				strong("LAN"), gray(fmt.Sprintf("%-10s %-8s", trunc(lan.Name, 10), trunc(lan.IfName, 8))), dhcp, strong(trunc(lan.Address, 18)))
			lines = append(lines, splitRow(left, right, w))
		}
	}

	// Management URL (the single standout cyan link) and quiet security summary.
	webLeft := fgDarkGray + "Web UI  " + reset + gray("-")
	if len(st.LANs) > 0 {
		if p, err := netip.ParsePrefix(st.LANs[0].Address); err == nil {
			webLeft = fgDarkGray + "Web UI  " + reset + fgCyan + bold + "https://" + p.Addr().String() + reset
		}
	}
	var statusRight string
	switch {
	case st.Pending > 0:
		unit := "changes"
		if st.Pending == 1 {
			unit = "change"
		}
		statusRight = yellow(fmt.Sprintf("%d pending %s", st.Pending, unit))
	case st.DNS.Encrypted != nil && st.DNS.Encrypted.State == "ok":
		statusRight = green("DNS Encrypted") + fgDarkGray + fmt.Sprintf(" · FW %d", st.Firewall.Rules) + reset
	default:
		statusRight = fgDarkGray + fmt.Sprintf("Firewall Active (%d)", st.Firewall.Rules) + reset
	}
	if w >= 96 {
		lines = append(lines, boxSep, splitRow(webLeft, statusRight, w))
	} else {
		lines = append(lines, "", splitRow(webLeft, statusRight, w))
	}
	return lines
}

func consoleHealth(h agent.HealthSummary) (badge, worstTitle string) {
	switch h.Level {
	case agent.HealthCritical:
		badge = red("[CRIT] Issue")
	case agent.HealthWarning:
		badge = yellow("[WARN] Attention")
	default:
		return green("[ OK ] Healthy"), ""
	}
	bestRank := -1
	for _, c := range h.Checks {
		r := 0
		if c.Level == agent.HealthWarning {
			r = 1
		} else if c.Level == agent.HealthCritical {
			r = 2
		}
		if r > bestRank {
			bestRank = r
			worstTitle = c.Title
			if c.ID == "services" && c.Detail != "" {
				worstTitle += " (" + c.Detail + ")"
			}
		}
	}
	return badge, worstTitle
}

func fmtUptime(sec int64) string {
	if sec <= 0 {
		return ""
	}
	d := sec / 86400
	h := (sec % 86400) / 3600
	m := (sec % 3600) / 60
	switch {
	case d > 0:
		return fmt.Sprintf("%dd %dh", d, h)
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	default:
		return fmt.Sprintf("%dm", m)
	}
}

func fmtCompact(n uint64) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	default:
		return fmt.Sprintf("%d", n)
	}
}

func fmtShortBps(v float64) string {
	switch {
	case v >= 1e9:
		return fmt.Sprintf("%.1fG", v/1e9)
	case v >= 1e6:
		return fmt.Sprintf("%.0fM", v/1e6)
	case v >= 1e3:
		return fmt.Sprintf("%.0fK", v/1e3)
	default:
		return fmt.Sprintf("%.0f", v)
	}
}

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "~"
	}
	return s
}

func assignInterfaces(c *client) {
	var nics []agent.NIC
	var st agent.State
	if err := c.do("GET", "/v1/nics", nil, &nics); err != nil || c.do("GET", "/v1/state", nil, &st) != nil {
		screen("Assign interfaces", []string{"Cannot reach the GateNova agent."})
		return
	}
	cfg := st.Running.Clone()
	if len(cfg.WANs) == 0 || len(cfg.LANs) == 0 || len(nics) == 0 {
		screen("Assign interfaces", []string{"No network ports found."})
		return
	}
	nicItems := func(mark func(string) string) []item {
		var out []item
		for _, n := range nics {
			link := gray("no link")
			if n.Carrier {
				link = green(fmt.Sprintf("%d Mbps", n.SpeedMb))
			}
			out = append(out, item{Label: n.Name + mark(n.Name), Detail: n.MAC + "  " + link})
		}
		return out
	}
	tip := []string{"Tip: unplug and reconnect a cable, then reopen", "Assign interfaces to identify each port."}
	w := choose("WAN port", append([]string{"Which port connects to your modem or ISP?"}, tip...),
		nicItems(func(n string) string {
			if n == cfg.WANs[0].Device {
				return gray(" (current)")
			}
			return ""
		}), "↑↓ move   Enter select   Esc cancel")
	if w < 0 {
		return
	}
	wan := nics[w].Name
	// LAN: every remaining port, unless the user narrows it down.
	var lans []string
	for _, n := range nics {
		if n.Name != wan {
			lans = append(lans, n.Name)
		}
	}
	if len(lans) == 0 {
		screen("Assign interfaces", []string{red("A LAN port is required."), "This machine has only one network port."})
		return
	}
	opt := choose("LAN ports", []string{"WAN: " + strong(wan), "LAN: " + strings.Join(lans, ", ")},
		[]item{{Label: "Bridge all remaining ports as LAN", Detail: "switch-like bridge"}, {Label: "Use only " + lans[0]}},
		"↑↓ move   Enter select   Esc cancel")
	if opt < 0 {
		return
	}
	if opt == 1 {
		lans = lans[:1]
	}
	cfg.WANs[0].Device = wan
	cfg.LANs[0].Devices = lans
	for i := 1; i < len(cfg.WANs); i++ { // a port can only belong to one interface
		if cfg.WANs[i].Device == wan || contains(lans, cfg.WANs[i].Device) {
			cfg.WANs[i].Enabled = false
		}
	}
	if cfg.IPTV.Enabled && (cfg.IPTV.Port == wan || contains(lans, cfg.IPTV.Port)) {
		cfg.IPTV.Enabled = false // the set-top box's port now belongs to the WAN or LAN
	}
	// Remove reassigned ports from secondary untagged LANs to avoid duplicate claims.
	for i := 1; i < len(cfg.LANs); i++ {
		if cfg.LANs[i].VLAN != 0 {
			continue
		}
		kept := cfg.LANs[i].Devices[:0]
		for _, d := range cfg.LANs[i].Devices {
			if d != wan && !contains(lans, d) {
				kept = append(kept, d)
			}
		}
		cfg.LANs[i].Devices = kept
	}
	if err := c.applyNow(cfg); err != nil {
		screen("Assign interfaces", []string{red("Not applied:"), err.Error()})
		return
	}
	screen("Assign interfaces", []string{green("Interfaces assigned."), "", "WAN  " + wan, "LAN  " + strings.Join(lans, ", ")})
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func setLANAddress(c *client) {
	var st agent.State
	if c.do("GET", "/v1/state", nil, &st) != nil {
		screen("LAN address", []string{"Cannot reach the GateNova agent."})
		return
	}
	cfg := st.Running.Clone()
	if len(cfg.LANs) == 0 {
		screen("LAN address", []string{red("No LAN interface configured.")})
		return
	}
	l := &cfg.LANs[0]
	v := prompt("LAN address", []string{
		"Current: " + strong(l.Address),
		"",
		"Enter the LAN address with prefix,",
		"for example 192.168.1.1/24. Leave empty to cancel.",
	}, "New address:")
	if v == "" {
		return
	}
	p, err := netip.ParsePrefix(v)
	if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 30 {
		screen("LAN address", []string{red("Use the form 192.168.1.1/24 (prefix /8 to /30).")})
		return
	}
	defStart, defEnd := dhcpRange(p)
	relay, dhcpOn := false, l.DHCP.Serves()
	if l.DHCP.Relays() {
		// Requests go to another server: keep that, or switch.
		choice := chooseDarkButtons("LAN DHCP", []string{
			"LAN address: " + strong(v),
			"",
			"DHCP requests on this LAN go to " + strong(strings.Join(l.DHCP.Relay, ", ")) + ".",
		}, []button{{Label: "Keep relay"}, {Label: "DHCP server"}, {Label: "Off"}}, 0, "←→ Switch   Enter Confirm   Esc Cancel")
		if choice < 0 {
			return
		}
		relay, dhcpOn = choice == 0, choice == 1
	} else {
		dhcpDefault := 0 // Yes
		if !dhcpOn {
			dhcpDefault = 1 // No
		}
		dhcpChoice := chooseDarkButtons("LAN DHCP server", []string{
			"LAN address: " + strong(v),
			"",
			"Enable DHCP server on this LAN?",
		}, []button{{Label: "Yes"}, {Label: "No"}}, dhcpDefault, "←→ Switch   Enter Confirm   Esc Cancel")
		if dhcpChoice < 0 {
			return
		}
		dhcpOn = dhcpChoice == 0
	}
	start, end := defStart, defEnd
	if dhcpOn {
		var errMsg string
		var startAddr, endAddr netip.Addr
		for {
			lines := []string{
				"LAN address:   " + strong(v),
				"Default range: " + strong(defStart+" - "+defEnd),
				"",
				"Enter a host number (e.g. 10) or a full IP.",
				"Press Enter to accept the default.",
			}
			if errMsg != "" {
				lines = append(lines, "", red(errMsg))
			}
			in := prompt("DHCP start address", lines, fmt.Sprintf("DHCP start [%s]:", defStart))
			a, perr := parseDHCPBound(in, p, defStart)
			if perr != nil {
				errMsg = perr.Error()
				continue
			}
			startAddr = a
			start = a.String()
			break
		}
		errMsg = ""
		for {
			lines := []string{
				"LAN address:   " + strong(v),
				"DHCP start:    " + strong(start),
				"",
				"Enter a host number (e.g. 250) or a full IP.",
				"Press Enter to accept the default.",
			}
			if errMsg != "" {
				lines = append(lines, "", red(errMsg))
			}
			in := prompt("DHCP end address", lines, fmt.Sprintf("DHCP end [%s]:", defEnd))
			a, perr := parseDHCPBound(in, p, defEnd)
			if perr != nil {
				errMsg = perr.Error()
				continue
			}
			if a.Less(startAddr) {
				errMsg = fmt.Sprintf("End address must be >= %s.", start)
				continue
			}
			endAddr = a
			end = endAddr.String()
			break
		}
	}

	l.Address = v
	if !relay {
		l.DHCP.Enabled, l.DHCP.Mode = dhcpOn, ""
	}
	l.DHCP.Start, l.DHCP.End = start, end
	// Static mappings outside the new subnet would fail validation.
	keep := []config.StaticLease{}
	dropped := 0
	for _, sl := range l.DHCP.StaticLeases {
		if a, err := netip.ParseAddr(sl.IP); err == nil && p.Masked().Contains(a) && a != p.Addr() {
			keep = append(keep, sl)
		} else {
			dropped++
		}
	}
	l.DHCP.StaticLeases = keep
	if err := c.applyNow(cfg); err != nil {
		screen("LAN address", []string{red("Not applied:"), err.Error()})
		return
	}
	lines := []string{green("LAN address set to " + v)}
	if relay {
		lines = append(lines, "DHCP relay: "+strings.Join(l.DHCP.Relay, ", "))
	} else if dhcpOn {
		lines = append(lines, "DHCP range: "+start+" - "+end)
	} else {
		lines = append(lines, "DHCP server: Disabled")
	}
	if dropped > 0 {
		lines = append(lines, yellow(fmt.Sprintf("Removed %d static lease(s) outside the new subnet.", dropped)))
	}
	lines = append(lines, "", "Web interface: https://"+p.Addr().String())
	screen("LAN address", lines)
}

// parseDHCPBound parses a user-entered DHCP boundary: empty selects fallback,
// a plain integer maps to a host inside p (last octet on /24..30, host offset
// on wider subnets), or a full IPv4 address.
func parseDHCPBound(input string, p netip.Prefix, fallback string) (netip.Addr, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return netip.ParseAddr(fallback)
	}
	base4 := p.Masked().Addr().As4()
	baseN := uint32(base4[0])<<24 | uint32(base4[1])<<16 | uint32(base4[2])<<8 | uint32(base4[3])
	size := uint32(1) << (32 - p.Bits())
	bcastN := baseN + size - 1
	bcast := netip.AddrFrom4([4]byte{byte(bcastN >> 24), byte(bcastN >> 16), byte(bcastN >> 8), byte(bcastN)})

	var addr netip.Addr
	if n, err := strconv.Atoi(input); err == nil && !strings.Contains(input, ".") {
		if n < 0 {
			return netip.Addr{}, fmt.Errorf("Host number must be positive.")
		}
		if p.Bits() >= 24 {
			if n > 255 {
				return netip.Addr{}, fmt.Errorf("Host number must be between 1 and 254.")
			}
			addr = netip.AddrFrom4([4]byte{base4[0], base4[1], base4[2], byte(n)})
		} else {
			if uint32(n) == 0 || uint32(n) >= size-1 {
				return netip.Addr{}, fmt.Errorf("Host offset %d is outside %s.", n, p.Masked())
			}
			v := baseN + uint32(n)
			addr = netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
		}
	} else {
		a, err := netip.ParseAddr(input)
		if err != nil || !a.Is4() {
			return netip.Addr{}, fmt.Errorf("Enter a valid IPv4 address or host number (e.g. 20).")
		}
		addr = a
	}
	if !p.Masked().Contains(addr) || addr == p.Masked().Addr() || addr == bcast {
		return netip.Addr{}, fmt.Errorf("%s is not a usable host inside %s.", addr, p.Masked())
	}
	if addr == p.Addr() {
		return netip.Addr{}, fmt.Errorf("%s is GateNova's own address.", addr)
	}
	return addr, nil
}

// dhcpRange picks a sensible pool: .20-.250 on a /24 (avoiding the router's
// own address), leaving .2-.19 for static infrastructure like APs and NAS.
func dhcpRange(p netip.Prefix) (string, string) {
	base := p.Masked().Addr().As4()
	n := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	size := uint32(1) << (32 - p.Bits())
	rb := p.Addr().As4()
	router := uint32(rb[0])<<24 | uint32(rb[1])<<16 | uint32(rb[2])<<8 | uint32(rb[3])
	f := func(v uint32) string {
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String()
	}
	var s, e uint32
	if p.Bits() == 24 {
		s, e = n+20, n+250
	} else {
		off := uint32(20)
		if size < 64 {
			off = 10
		}
		if size < 32 {
			off = 2
		}
		s, e = n+off, n+size-2
	}
	if router >= s && router <= e {
		if router-n > (n+size-2)-router {
			e = router - 1
			if s > e {
				s = n + 1
			}
		} else {
			s = router + 1
			if s > e {
				e = n + size - 2
			}
		}
	}
	return f(s), f(e)
}

func resetPassword() {
	if !confirmBox("Reset sign-in", "Remove all accounts and two-step verification?") {
		return
	}
	for _, f := range []string{"/users.json", "/admin.json"} {
		if err := os.Remove(apiData + f); err != nil && !os.IsNotExist(err) {
			screen("Reset sign-in", []string{red("Failed: ") + err.Error()})
			return
		}
	}
	screen("Reset sign-in", []string{green("Done."), "Open the web interface to create a new admin account."})
}

func factoryReset() {
	v := prompt("Factory reset", []string{red("This erases all settings, accounts and API tokens, then reboots."), "The audit log is kept.", "", "Type RESET to continue, anything else to cancel."}, ">")
	if v != "RESET" {
		return
	}
	// Both write their files again while they run and when they stop.
	_ = exec.Command("systemctl", "stop", "gatenova-api.service", "gatenova-agent.service").Run()
	if err := eraseState(agent.StateDir, apiData); err != nil {
		screen("Factory reset", []string{red("Not everything could be erased: ") + err.Error(), "", "GateNova reboots now."})
	} else {
		fmt.Print(clear + "Settings erased. Rebooting ...\n")
	}
	_ = exec.Command("systemctl", "reboot").Run()
}

// eraseState empties the directories that outlive a restart, so the next
// start is a first one. It names what stays, not what goes: a list of files
// to erase would miss those added later.
func eraseState(dirs ...string) error {
	var errs []error
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
		for _, e := range entries {
			if e.Name() != "audit.jsonl" {
				errs = append(errs, os.RemoveAll(filepath.Join(dir, e.Name())))
			}
		}
	}
	return errors.Join(errs...)
}
