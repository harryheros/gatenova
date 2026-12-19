package console

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"
)

// A small full-screen text UI for the console and the installer: arrow keys
// or number keys to move, Enter to choose. Plain ANSI 16-color escapes and
// stty, no extra libraries, so it renders true colors identically on the
// Linux virtual console (tty1), serial lines, noVNC, and SSH.

const (
	esc      = "\033["
	clear    = esc + "H" + esc + "2J" + esc + "3J"
	home     = esc + "H"
	clearEOL = esc + "K"
	clearEOS = esc + "J"
	hideCur  = esc + "?25l"
	showCur  = esc + "?25h"
	reset    = esc + "0m"
	bold     = esc + "1m"

	// Standard 16-color VGA foregrounds (supported natively by Linux tty1).
	fgBlack      = esc + "30m"
	fgRedDark    = esc + "31m"
	fgGreenDark  = esc + "32m"
	fgYellowDark = esc + "33m"
	fgBlueDark   = esc + "34m"
	fgCyanDark   = esc + "36m"
	fgLightGray  = esc + "37m"
	fgDarkGray   = esc + "90m"
	fgRed        = esc + "91m"
	fgGreen      = esc + "92m"
	fgYellow     = esc + "93m"
	fgBlue       = esc + "94m"
	fgCyan       = esc + "96m"
	fgWhite      = esc + "97m"
	fgGray       = fgLightGray

	// Standard 8-color VGA backgrounds (never quantized to black on tty1).
	bgBlack = esc + "40m"
	bgRed   = esc + "41m"
	bgGreen = esc + "42m"
	bgBlue  = esc + "44m"
	bgCyan  = esc + "46m"
	bgGray  = esc + "47m"

	// Dark console theme highlights: unified GateNova blue brand accent.
	bgHead      = bgBlue + fgWhite
	bgSel       = bgBlue + fgWhite + bold
	bgSelDanger = bgRed + fgWhite + bold

	// Classic installer dialog base (light gray window, black text).
	dlgBody = bgGray + fgBlack

	boxWidth  = 74
	wideWidth = 108
	dlgWidth  = 68
	boxSep    = "\x00SEP"
	chooseEOF = -2
	chooseHlp = -3
)

type boxChars struct {
	tl, tr, bl, br, h, v, ml, mr string
}

func currentBoxChars() boxChars {
	if os.Getenv("GATENOVA_SSH") != "" {
		return boxChars{tl: "╭", tr: "╮", bl: "╰", br: "╯", h: "─", v: "│", ml: "├", mr: "┤"}
	}
	return boxChars{tl: "┌", tr: "┐", bl: "└", br: "┘", h: "─", v: "│", ml: "├", mr: "┤"}
}

type stepState int

const (
	stepPending stepState = iota
	stepRunning
	stepDone
	stepFailed
)

type progressStep struct {
	Label string
	State stepState
}

type item struct {
	Label  string
	Detail string
	Danger bool
}

type button struct {
	Label  string
	Danger bool
}

func stty(args ...string) {
	c := exec.Command("stty", args...)
	c.Stdin = os.Stdin
	_ = c.Run()
}

func termSize() (rows, cols int) {
	c := exec.Command("stty", "size")
	c.Stdin = os.Stdin
	out, _ := c.Output()
	return parseSize(string(out))
}

// parseSize reads `stty size` output. Serial consoles usually report
// "0 0" (nobody told the kernel the size); assume 24x80 then.
func parseSize(out string) (rows, cols int) {
	fmt.Sscanf(out, "%d %d", &rows, &cols)
	if rows <= 0 {
		rows = 24
	}
	if cols <= 0 {
		cols = 80
	}
	return rows, cols
}

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func pad(s string, w int) string {
	n := visLen(s)
	if n >= w {
		return s
	}
	return s + strings.Repeat(" ", w-n)
}

// fit pads s to exact visible width w, or truncates it cleanly while keeping
// ANSI color escapes valid so the right box border always stays aligned.
func fit(s string, w int) string {
	if w <= 0 {
		return ""
	}
	n := visLen(s)
	if n <= w {
		return s + strings.Repeat(" ", w-n)
	}
	var b strings.Builder
	in := false
	seen := 0
	limit := w
	if w > 1 {
		limit = w - 1
	}
	for _, r := range s {
		if r == '\033' {
			in = true
			b.WriteRune(r)
			continue
		}
		if in {
			b.WriteRune(r)
			if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' {
				in = false
			}
			continue
		}
		if seen >= limit {
			break
		}
		b.WriteRune(r)
		seen++
	}
	if w > 1 {
		b.WriteString(reset + "…")
	} else {
		b.WriteString(reset)
	}
	return b.String()
}

// splitRow places left and right strings on opposite edges of width w.
func splitRow(left, right string, w int) string {
	lw, rw := visLen(left), visLen(right)
	gap := w - lw - rw
	if gap < 2 {
		if rw+2 >= w {
			return fit(left, w)
		}
		return fit(left, w-rw-2) + "  " + right
	}
	return left + strings.Repeat(" ", gap) + right
}

// miniBar draws a compact color-coded utilization meter (e.g. [██░░░░]).
func miniBar(pct float64, width int) string {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := int(pct*float64(width)/100 + 0.5)
	if pct > 0 && filled == 0 {
		filled = 1
	}
	if filled > width {
		filled = width
	}
	col := fgGreen
	switch {
	case pct >= 90:
		col = fgRed
	case pct >= 70:
		col = fgYellow
	}
	return fgDarkGray + "[" + reset + col + strings.Repeat("█", filled) + reset + fgDarkGray + strings.Repeat("░", width-filled) + "]" + reset
}

func stripANSI(s string) string {
	var b strings.Builder
	in := false
	for _, r := range s {
		switch {
		case r == '\033':
			in = true
		case in && (r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z'):
			in = false
		case !in:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// writeFrame writes a full frame atomically in a single stdout write to prevent
// mid-frame tearing or flicker. In raw terminal mode, newlines become CRLF.
func writeFrame(s string, raw bool) {
	if raw {
		s = strings.ReplaceAll(s, "\n", "\r\n")
	}
	_, _ = os.Stdout.WriteString(s)
}

// frame draws a centered dark-theme box with a full screen clear.
func frame(title string, body []string) string {
	rows, cols := termSize()
	return frameSizedMode(rows, cols, title, body, true)
}

func frameWidth(cols int) int {
	w := boxWidth
	if cols-4 > w {
		w = cols - 4
		if w > wideWidth {
			w = wideWidth
		}
	} else if cols-4 < w {
		w = cols - 4
	}
	if w < 20 {
		w = 20 // too narrow to be useful anyway; let the terminal wrap
	}
	return w
}

func frameSized(rows, cols int, title string, body []string) string {
	return frameSizedMode(rows, cols, title, body, true)
}

func frameSizedMode(rows, cols int, title string, body []string, fullClear bool) string {
	w := frameWidth(cols)
	left := (cols - w - 2) / 2
	if left < 0 {
		left = 0
	}
	tallHead := len(body)+6 <= rows
	chrome := 4
	if tallHead {
		chrome = 6
	}
	top := (rows - len(body) - chrome) / 2
	if top < 0 {
		top = 0
	}
	ind := strings.Repeat(" ", left)
	bc := currentBoxChars()
	edge := fgCyanDark
	var b strings.Builder
	if fullClear {
		b.WriteString(clear)
	} else {
		b.WriteString(home)
	}
	for i := 0; i < top; i++ {
		b.WriteString(clearEOL + "\n")
	}
	logo := bgHead + fgCyan + bold + "  ◆ " + fgWhite + "Gate" + fgCyan + "Nova"
	if w >= 88 {
		logo += reset + bgHead + fgLightGray + "  │  Firewall OS"
	}
	rightTitle := reset + bgHead + fgWhite + title + "  "
	headGap := w - visLen(logo) - visLen(rightTitle)
	var headLine string
	if headGap >= 2 {
		headLine = logo + reset + bgHead + strings.Repeat(" ", headGap) + rightTitle + reset
	} else {
		headLine = bgHead + fit(logo+"  "+title, w) + reset
	}
	headBlank := bgHead + strings.Repeat(" ", w) + reset
	b.WriteString(ind + edge + bc.tl + strings.Repeat(bc.h, w) + bc.tr + reset + clearEOL + "\n")
	if tallHead {
		b.WriteString(ind + edge + bc.v + reset + headBlank + edge + bc.v + reset + clearEOL + "\n")
	}
	b.WriteString(ind + edge + bc.v + reset + headLine + edge + bc.v + reset + clearEOL + "\n")
	if tallHead {
		b.WriteString(ind + edge + bc.v + reset + headBlank + edge + bc.v + reset + clearEOL + "\n")
	}
	b.WriteString(ind + edge + bc.ml + strings.Repeat(bc.h, w) + bc.mr + reset + clearEOL + "\n")
	for _, l := range body {
		if l == boxSep {
			b.WriteString(ind + edge + bc.ml + strings.Repeat(bc.h, w) + bc.mr + reset + clearEOL + "\n")
			continue
		}
		b.WriteString(ind + edge + bc.v + reset + fit(" "+l, w) + edge + bc.v + reset + clearEOL + "\n")
	}
	b.WriteString(ind + edge + bc.bl + strings.Repeat(bc.h, w) + bc.br + reset + clearEOL + "\n")
	b.WriteString(clearEOS)
	return b.String()
}

// dialogWidth returns the interior width of the classic installer dialog box.
func dialogWidth(cols int) int {
	w := dlgWidth
	if cols-6 < w {
		w = cols - 6
	}
	if w < 20 {
		w = 20
	}
	return w
}

// normalizeDialogLine keeps every reset inside a gray dialog body from leaking
// back to a black background.
func normalizeDialogLine(s string) string {
	return dlgBody + strings.ReplaceAll(s, reset, reset+dlgBody)
}

// recessedBox wraps content lines in a 3D sunken inner panel inside the
// light-gray dialog: dark-gray top/left bevel and bright-white bottom/right
// bevel, creating a classic recessed well with zero black outer frame clutter.
func recessedBox(lines []string, innerW int) []string {
	if innerW < 8 {
		return lines
	}
	w := innerW - 2
	out := make([]string, 0, len(lines)+2)
	out = append(out, fgDarkGray+"┌"+strings.Repeat("─", w)+fgWhite+"┐"+reset)
	for _, l := range lines {
		out = append(out, fgDarkGray+"│"+reset+normalizeDialogLine(fit(l, w))+fgWhite+"│"+reset)
	}
	out = append(out, fgDarkGray+"└"+fgWhite+strings.Repeat("─", w)+"┘"+reset)
	return out
}

// dialogFrameSized renders a classic 3D-beveled installer screen:
// full-screen blue backdrop, top bar with optional right-aligned step label
// (split on "|" in banner), floating light-gray window with bright-white
// top/left highlight, NO black border lines inside the gray block, and a
// crisp black drop shadow on the blue canvas.
// When fullClear is false it overwrites in place from cursor home (zero flicker).
func dialogFrameSized(rows, cols int, banner, title string, body []string, footer string, fullClear bool) string {
	if rows < 12 {
		rows = 12
	}
	if cols < 26 {
		cols = 26
	}
	w := dialogWidth(cols)
	padded := make([]string, 0, len(body)+2)
	padded = append(padded, "")
	padded = append(padded, body...)
	padded = append(padded, "")

	boxH := len(padded) + 2 // top edge + body + bottom edge
	availTop := 2           // row 0 banner, row 1 rule
	availBot := rows - 1    // last row reserved for footer
	if availBot-availTop < boxH {
		padded = body
		boxH = len(padded) + 2
	}
	top := availTop + (availBot-availTop-boxH)/2
	if top < availTop {
		top = availTop
	}
	left := (cols - w - 2) / 2
	if left < 1 {
		left = 1
	}
	rightStart := left + w + 2
	shadowCols := 2
	if rightStart+shadowCols > cols {
		shadowCols = max(0, cols-rightStart)
	}

	bannerLeft, bannerRight, hasStep := strings.Cut(banner, "|")
	bannerLeft = strings.TrimSpace(bannerLeft)
	bannerRight = strings.TrimSpace(bannerRight)

	var b strings.Builder
	if fullClear {
		b.WriteString(clear)
	} else {
		b.WriteString(home)
	}

	blueSpan := func(n int) string {
		if n <= 0 {
			return ""
		}
		return reset + bgBlue + strings.Repeat(" ", n)
	}

	for r := 0; r < rows; r++ {
		switch {
		case r == 0:
			if hasStep && bannerRight != "" {
				leftTxt := reset + bgBlue + fgCyan + bold + "  " + bannerLeft
				rightTxt := reset + bgBlue + fgWhite + bannerRight + "  "
				gap := cols - visLen(leftTxt) - visLen(rightTxt)
				if gap >= 2 {
					b.WriteString(leftTxt + reset + bgBlue + strings.Repeat(" ", gap) + rightTxt + reset)
				} else {
					b.WriteString(reset + bgBlue + fgCyan + bold + fit("  "+bannerLeft, cols) + reset)
				}
			} else {
				b.WriteString(reset + bgBlue + fgCyan + bold + fit("  "+bannerLeft, cols) + reset)
			}
		case r == 1:
			rule := " " + strings.Repeat("─", max(0, cols-2)) + " "
			b.WriteString(reset + bgBlue + fgLightGray + fit(rule, cols) + reset)
		case r == rows-1:
			txt := "  " + footer
			b.WriteString(reset + bgBlue + fgLightGray + fit(txt, cols) + reset)
		case r == top:
			// Raised light-gray top bevel: bright white highlight + centered dark-blue title,
			// with NO black outer corner or border lines.
			t := ""
			if title != "" {
				t = " " + title + " "
				if visLen(t) > w-4 {
					t = " " + trunc(title, max(1, w-6)) + " "
				}
			}
			tl := visLen(t)
			lDash := (w - tl) / 2
			rDash := w - tl - lDash
			b.WriteString(blueSpan(left))
			b.WriteString(reset + bgGray + fgWhite + " " + strings.Repeat("─", lDash))
			if t != "" {
				b.WriteString(reset + bgGray + fgBlueDark + t)
			}
			b.WriteString(reset + bgGray + fgWhite + strings.Repeat("─", rDash) + " ")
			b.WriteString(blueSpan(cols - rightStart))
			b.WriteString(reset)
		case r > top && r < top+boxH-1:
			line := padded[r-top-1]
			b.WriteString(blueSpan(left))
			if line == boxSep {
				b.WriteString(reset + bgGray + fgWhite + " " + fgWhite + strings.Repeat("─", w) + " ")
			} else {
				content := normalizeDialogLine(fit("  "+line, w))
				b.WriteString(reset + bgGray + fgWhite + " " + reset + content + reset + bgGray + " ")
			}
			if shadowCols > 0 {
				b.WriteString(reset + bgBlack + strings.Repeat(" ", shadowCols))
			}
			b.WriteString(blueSpan(cols - rightStart - shadowCols))
			b.WriteString(reset)
		case r == top+boxH-1:
			// Clean borderless bottom edge of the floating gray slab above the drop shadow.
			b.WriteString(blueSpan(left))
			b.WriteString(reset + bgGray + strings.Repeat(" ", w+2))
			if shadowCols > 0 {
				b.WriteString(reset + bgBlack + strings.Repeat(" ", shadowCols))
			}
			b.WriteString(blueSpan(cols - rightStart - shadowCols))
			b.WriteString(reset)
		case r == top+boxH && top+boxH < rows-1:
			// Bottom black drop shadow row.
			shLeft := left + 2
			shW := min(w+2, cols-shLeft)
			b.WriteString(blueSpan(shLeft))
			if shW > 0 {
				b.WriteString(reset + bgBlack + strings.Repeat(" ", shW))
			}
			b.WriteString(blueSpan(cols - shLeft - max(0, shW)))
			b.WriteString(reset)
		default:
			b.WriteString(reset + bgBlue + strings.Repeat(" ", cols) + reset)
		}
		if r < rows-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// choose shows a dark-theme menu and returns the chosen index, or -1 for Esc/q.
func choose(title string, header []string, items []item, footer string) int {
	return chooseLive(title, func() []string { return header }, items, footer, 0)
}

// chooseLive is choose with a header that is read again every interval
// while no key is pressed, and the menu redrawn in place when it changed.
func chooseLive(title string, headerFn func() []string, items []item, footer string, interval time.Duration) int {
	header := headerFn()
	sel := 0
	stty("raw", "-echo")
	defer stty("sane")
	fmt.Print(hideCur)
	defer fmt.Print(showCur)
	buf := make([]byte, 8)
	lastR, lastC := -1, -1
	for {
		rows, cols := termSize()
		fullClear := rows != lastR || cols != lastC
		lastR, lastC = rows, cols
		w := frameWidth(cols)
		inner := w - 2
		body := append([]string{}, header...)
		if len(header) > 0 {
			body = append(body, boxSep)
		}
		detailCol := 34
		if inner < 60 {
			detailCol = 28
		}
		for i, it := range items {
			num := fmt.Sprintf("%d", i+1)
			if i >= 9 {
				num = " "
			}
			label := fgWhite + it.Label + reset
			if it.Danger {
				label = fgRed + it.Label + reset
			}
			line := fmt.Sprintf("  %s  %s", fgDarkGray+num+reset, label)
			if it.Detail != "" {
				line = pad(line, detailCol) + fgLightGray + it.Detail + reset
			}
			if i == sel {
				plain := stripANSI(line)
				hl := bgSel
				if it.Danger {
					hl = bgSelDanger
				}
				line = hl + fit("►"+plain[1:], inner) + reset
			}
			body = append(body, line)
		}
		body = append(body, boxSep, fgGray+footer+reset)
		writeFrame(frameSizedMode(rows, cols, title, body, fullClear), true)
		for interval > 0 && !keyWaiting(interval) {
			if h := headerFn(); strings.Join(h, "\n") != strings.Join(header, "\n") {
				header = h
				break
			}
		}
		if interval > 0 && !keyWaiting(0) {
			continue // the header changed: redraw in place
		}
		n, err := os.Stdin.Read(buf)
		if err != nil {
			return chooseEOF
		}
		k := string(buf[:n])
		switch {
		case k == "\r" || k == "\n":
			return sel
		case k == "\033[A" || k == "k":
			sel = (sel - 1 + len(items)) % len(items)
		case k == "\033[B" || k == "j" || k == "\t":
			sel = (sel + 1) % len(items)
		case k == "\033" || k == "q":
			return -1
		case k == "?" || k == "\033OP" || k == "\033[11~":
			return chooseHlp
		case len(k) == 1 && k[0] >= '1' && k[0] <= '9':
			if i := int(k[0] - '1'); i < len(items) {
				return i
			}
		case k == "\x03":
			return -1
		}
	}
}

// buildDialogMenuLines formats items inside a 3D recessed inner panel for
// classic blue+gray installer menus.
func buildDialogMenuLines(header []string, items []item, sel, inner int) []string {
	body := append([]string{}, header...)
	if len(header) > 0 {
		body = append(body, "")
	}
	wellW := inner - 2
	detailCol := 18
	for _, it := range items {
		if l := visLen(it.Label) + 9; l > detailCol {
			detailCol = l
		}
	}
	if detailCol > wellW/2 && wellW > 28 {
		detailCol = wellW / 2
	}
	menuRows := make([]string, 0, len(items))
	for i, it := range items {
		num := fmt.Sprintf("%d", i+1)
		if i >= 9 {
			num = " "
		}
		if i == sel {
			hl := bgBlue + fgWhite + bold
			if it.Danger {
				hl = bgRed + fgWhite + bold
			}
			row := fmt.Sprintf(" [●] %s  %s", num, it.Label)
			if it.Detail != "" {
				row = pad(row, detailCol) + it.Detail
			}
			menuRows = append(menuRows, hl+fit(row, wellW)+reset)
		} else {
			lbl := fgBlueDark + it.Label + dlgBody
			if it.Danger {
				lbl = fgBlack + it.Label + dlgBody
			}
			row := fmt.Sprintf(" [ ] %s  %s", fgBlack+num+dlgBody, lbl)
			if it.Detail != "" {
				row = pad(row, detailCol) + fgBlack + it.Detail
			}
			menuRows = append(menuRows, row)
		}
	}
	body = append(body, recessedBox(menuRows, inner)...)
	return body
}

// chooseDialog shows a classic 3D-beveled blue+gray installer menu with a
// recessed inner selection well and zero flicker.
func chooseDialog(banner, title string, header []string, items []item, footer string) int {
	sel := 0
	stty("raw", "-echo")
	defer stty("sane")
	fmt.Print(hideCur)
	defer fmt.Print(showCur)
	buf := make([]byte, 8)
	lastR, lastC := -1, -1
	for {
		rows, cols := termSize()
		fullClear := rows != lastR || cols != lastC
		lastR, lastC = rows, cols
		w := dialogWidth(cols)
		inner := w - 4 // 2 spaces left + 2 spaces right inside dialog
		body := buildDialogMenuLines(header, items, sel, inner)
		writeFrame(dialogFrameSized(rows, cols, banner, title, body, footer, fullClear), true)
		n, err := os.Stdin.Read(buf)
		if err != nil {
			return chooseEOF
		}
		k := string(buf[:n])
		switch {
		case k == "\r" || k == "\n":
			return sel
		case k == "\033[A" || k == "k":
			sel = (sel - 1 + len(items)) % len(items)
		case k == "\033[B" || k == "j" || k == "\t":
			sel = (sel + 1) % len(items)
		case k == "\033" || k == "q":
			return -1
		case len(k) == 1 && k[0] >= '1' && k[0] <= '9':
			if i := int(k[0] - '1'); i < len(items) {
				return i
			}
		case k == "\x03":
			return -1
		}
	}
}

// formatButtonRow renders centered horizontal buttons (e.g. < Back >  < Erase & Install >).
func formatButtonRow(buttons []button, sel int, innerW int, dark bool) string {
	const gap = 6
	parts := make([]string, len(buttons))
	total := 0
	for i, bt := range buttons {
		raw := "  < " + bt.Label + " >  "
		total += visLen(raw)
		if i > 0 {
			total += gap
		}
		if i == sel {
			if bt.Danger {
				parts[i] = bgRed + fgWhite + bold + raw + reset
			} else if dark {
				parts[i] = bgSel + raw + reset
			} else {
				parts[i] = bgBlue + fgWhite + bold + raw + reset
			}
		} else {
			if bt.Danger {
				if dark {
					parts[i] = fgRed + raw + reset
				} else {
					parts[i] = fgBlack + raw + dlgBody
				}
			} else if dark {
				parts[i] = fgGray + raw + reset
			} else {
				parts[i] = fgBlack + raw + dlgBody
			}
		}
	}
	padL := (innerW - total) / 2
	if padL < 0 {
		padL = 0
	}
	return strings.Repeat(" ", padL) + strings.Join(parts, strings.Repeat(" ", gap))
}

// chooseDialogButtons shows a classic blue+gray dialog with horizontal appliance-style
// confirmation buttons (←/→/Tab switch, Enter confirms, Esc cancels).
func chooseDialogButtons(banner, title string, lines []string, buttons []button, defaultIdx int, footer string) int {
	sel := defaultIdx
	if sel < 0 || sel >= len(buttons) {
		sel = 0
	}
	stty("raw", "-echo")
	defer stty("sane")
	fmt.Print(hideCur)
	defer fmt.Print(showCur)
	buf := make([]byte, 8)
	lastR, lastC := -1, -1
	for {
		rows, cols := termSize()
		fullClear := rows != lastR || cols != lastC
		lastR, lastC = rows, cols
		inner := dialogWidth(cols) - 4
		body := append([]string{}, lines...)
		body = append(body, "", formatButtonRow(buttons, sel, inner, false))
		writeFrame(dialogFrameSized(rows, cols, banner, title, body, footer, fullClear), true)
		n, err := os.Stdin.Read(buf)
		if err != nil {
			return chooseEOF
		}
		k := string(buf[:n])
		switch {
		case k == "\r" || k == "\n":
			return sel
		case k == "\033[C" || k == "\033[B" || k == "\t" || k == "l" || k == "j":
			sel = (sel + 1) % len(buttons)
		case k == "\033[D" || k == "\033[A" || k == "h" || k == "k":
			sel = (sel - 1 + len(buttons)) % len(buttons)
		case k == "\033" || k == "q" || k == "\x03":
			return -1
		}
	}
}

// chooseDarkButtons shows a dark-theme dialog with horizontal confirmation buttons.
func chooseDarkButtons(title string, lines []string, buttons []button, defaultIdx int, footer string) int {
	sel := defaultIdx
	if sel < 0 || sel >= len(buttons) {
		sel = 0
	}
	stty("raw", "-echo")
	defer stty("sane")
	fmt.Print(hideCur)
	defer fmt.Print(showCur)
	buf := make([]byte, 8)
	lastR, lastC := -1, -1
	for {
		rows, cols := termSize()
		fullClear := rows != lastR || cols != lastC
		lastR, lastC = rows, cols
		inner := frameWidth(cols) - 2
		body := append([]string{}, lines...)
		body = append(body, "", boxSep, formatButtonRow(buttons, sel, inner, true), boxSep, fgGray+footer+reset)
		writeFrame(frameSizedMode(rows, cols, title, body, fullClear), true)
		n, err := os.Stdin.Read(buf)
		if err != nil {
			return chooseEOF
		}
		k := string(buf[:n])
		switch {
		case k == "\r" || k == "\n":
			return sel
		case k == "\033[C" || k == "\033[B" || k == "\t" || k == "l" || k == "j":
			sel = (sel + 1) % len(buttons)
		case k == "\033[D" || k == "\033[A" || k == "h" || k == "k":
			sel = (sel - 1 + len(buttons)) % len(buttons)
		case k == "\033" || k == "q" || k == "\x03":
			return -1
		}
	}
}

// screenDialog shows an informational classic installer dialog with a single < OK > button.
func screenDialog(banner, title string, lines []string) {
	_ = chooseDialogButtons(banner, title, lines, []button{{Label: "OK"}}, 0, "Enter Continue")
}

// keyWaiting reports whether input arrives on the terminal within d.
func keyWaiting(d time.Duration) bool {
	fd := int(os.Stdin.Fd())
	var set syscall.FdSet
	set.Bits[fd/64] |= 1 << (uint(fd) % 64)
	tv := syscall.NsecToTimeval(d.Nanoseconds())
	n, err := syscall.Select(fd+1, &set, nil, nil, &tv)
	return err != nil || n > 0 // on an error, let the read report it
}

// readLine reads one line from os.Stdin without buffering ahead, so raw
// reads in chooseLive stay synchronized with line-mode prompts.
func readLine() (string, error) {
	var b []byte
	var ch [1]byte
	for {
		n, err := os.Stdin.Read(ch[:])
		if n > 0 {
			if ch[0] == '\n' {
				return string(b), nil
			}
			if ch[0] != '\r' && len(b) < 4096 {
				b = append(b, ch[0])
			}
		}
		if err != nil {
			if len(b) > 0 {
				return string(b), nil
			}
			return "", err
		}
	}
}

// screen shows a dark-theme message box and waits for Enter.
func screen(title string, lines []string) {
	body := append(append([]string{}, lines...), boxSep, fgGray+"Press Enter to continue"+reset)
	writeFrame(frame(title, body), false)
	_, _ = readLine()
}

// prompt shows a dark-theme box and reads one line of text below it.
func prompt(title string, lines []string, label string) string {
	body := append(append([]string{}, lines...), "")
	writeFrame(frame(title, body), false)
	_, _ = os.Stdout.WriteString(showCur + "  " + bold + fgWhite + label + reset + " ")
	s, err := readLine()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func green(s string) string  { return fgGreen + s + reset }
func red(s string) string    { return fgRed + s + reset }
func yellow(s string) string { return fgYellow + s + reset }
func gray(s string) string   { return fgGray + s + reset }
func strong(s string) string {
	return bold + fgWhite + s + reset
}

// Calm, clean color helpers for the light-gray installer dialog box.
// Plain dark-red / dark-green text without loud background bands so warnings
// inform without alarming the administrator.
func dlgMuted(s string) string  { return fgBlack + s + reset }
func dlgBlue(s string) string   { return fgBlueDark + s + reset }
func dlgRed(s string) string    { return fgRedDark + s + reset }
func dlgGreen(s string) string  { return fgGreenDark + s + reset }
func dlgStrong(s string) string { return fgBlack + s + reset }

// progressLines formats installation steps and an activity bar for dark screens.
func progressLines(steps []progressStep, tick int, elapsed time.Duration) []string {
	return progressLinesStyled(steps, tick, elapsed, false)
}

// progressLinesDialog formats installation steps and a high-contrast progress
// bar for the light-gray installer dialog box.
func progressLinesDialog(steps []progressStep, tick int, elapsed time.Duration) []string {
	return progressLinesStyled(steps, tick, elapsed, true)
}

func progressLinesStyled(steps []progressStep, tick int, elapsed time.Duration, light bool) []string {
	spin := []string{"/", "-", "\\", "|"}
	out := make([]string, 0, len(steps)+3)
	done := 0
	running := false
	okCol, runCol, failCol, mutedCol := fgGreen, fgCyan+bold, fgRed, fgGray
	doneBar, activeBar, emptyBar := fgGreen, fgCyan, fgDarkGray
	if light {
		okCol, runCol, failCol, mutedCol = fgGreenDark, fgBlueDark, fgRedDark, fgBlack
		doneBar, activeBar, emptyBar = fgBlueDark, fgBlack, fgDarkGray
	}
	for _, st := range steps {
		switch st.State {
		case stepDone:
			done++
			out = append(out, okCol+"[  OK  ]"+reset+" "+st.Label)
		case stepRunning:
			running = true
			lbl := strong(st.Label)
			if light {
				lbl = dlgStrong(st.Label)
			}
			out = append(out, runCol+"[  "+spin[tick%len(spin)]+"   ]"+reset+" "+lbl)
		case stepFailed:
			if light {
				out = append(out, failCol+"[ FAIL ]"+reset+" "+dlgStrong(st.Label))
			} else {
				out = append(out, failCol+"[ FAIL ]"+reset+" "+failCol+st.Label+reset)
			}
		default:
			out = append(out, mutedCol+"[      ] "+st.Label+reset)
		}
	}
	barW := 34
	filled := 0
	pct := 0
	if len(steps) > 0 {
		filled = done * barW / len(steps)
		pct = done * 100 / len(steps)
		if running && pct < 95 {
			pct += 100 / (len(steps) * 2)
		}
	}
	var bar strings.Builder
	for i := 0; i < barW; i++ {
		switch {
		case i < filled:
			bar.WriteString(doneBar + "█" + reset)
		case running && i == filled+(tick%max(1, barW-filled)):
			bar.WriteString(activeBar + "█" + reset)
		default:
			bar.WriteString(emptyBar + "░" + reset)
		}
	}
	sec := int(elapsed.Seconds())
	out = append(out, "", fmt.Sprintf("  %s  %3d%%  %s", bar.String(), pct, mutedCol+fmt.Sprintf("%02d:%02d", sec/60, sec%60)+reset))
	return out
}

// largerFont switches a big screen to the kernel's 16x32 font. The console
// starts in the 8x16 font, which on a 1280x800 screen (a common firmware
// mode, and what many virtual machines show) makes the menu a small box in
// the middle; at 1280x800 and up the 16x32 font still leaves 80x25 or more.
// Only a Linux virtual terminal takes the request: on a serial line the
// ioctl fails and nothing changes.
func largerFont() {
	rows, cols := termSize()
	if rows < 50 || cols < 160 {
		return
	}
	name := []byte("TER16x32\x00")
	op := struct {
		op, flags, width, height, charcount uint32
		data                                *byte
	}{op: 2 /* KD_FONT_OP_SET_DEFAULT */, data: &name[0]}
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, os.Stdin.Fd(), 0x4B72 /* KDFONTOP */, uintptr(unsafe.Pointer(&op)))
}
