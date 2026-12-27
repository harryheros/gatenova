package console

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// installerPalette is what the installer's 16 colours are on the machine's
// own screen: a Linux virtual terminal lets a program choose them. A serial
// line, or any other terminal, keeps its own colours. The index is that of
// the ANSI colours: 30-37, then 90-97. Only 0 to 7 can be a background.
var installerPalette = [16]string{
	"262626", // 0 text, and the window's outer edge in the shade
	"d70000", // 1 what will be lost, and failures
	"008700", // 2 done
	"b4b4b4", // 3 what a bar has yet to fill
	"005fff", // 4 titles, names and the chosen line
	"0047a2", // 5 the backdrop
	"dfdfdf", // 6 around the window
	"d0d0d0", // 7 the window
	"767676", // 8 edges in the shade
	"ff5555", // 9 to 13 not used
	"55ff55",
	"ffff55",
	"5555ff",
	"ff55ff",
	"5fd7ff", // 14 the logo
	"ffffff", // 15 edges in the light, and text on blue
}

// installerColours is true while the terminal shows installerPalette, and
// thinEdges once its font has the characters for the window's edges.
var installerColours, thinEdges bool

// fontWidth and fontHeight are the size of the console's characters in dots,
// known with thinEdges.
var fontWidth, fontHeight int

// ownColours gives a virtual terminal its usual palette back.
const ownColours = "\033]R"

// enterInstaller gives the terminal the installer's colours if it is a
// virtual terminal. Elsewhere the sequence would end up as text.
func enterInstaller() {
	if installerColours || !virtualTerminal() {
		return
	}
	var b strings.Builder
	for i, c := range installerPalette {
		fmt.Fprintf(&b, "\033]P%X%s", i, c)
	}
	_, _ = os.Stdout.WriteString(b.String())
	installerColours = true
	thinEdges = thinEdges || loadEdges()
}

// leaveInstaller gives the terminal its own colours back.
func leaveInstaller() {
	if installerColours {
		_, _ = os.Stdout.WriteString(ownColours)
		installerColours = false
	}
}

// backdropColour is the background around the installer's window.
func backdropColour() string {
	if installerColours {
		return esc + "45m"
	}
	return bgBlue
}

// bannerColour is that of the bar along the top, with the name on it. It
// stands out from the backdrop.
func bannerColour() string {
	if installerColours {
		return reset + bgBlue + fgWhite
	}
	return reset + esc + "30;47m"
}

// trackColour is that of the part a bar has yet to fill, or that behind it.
func trackColour(behind bool) string {
	switch {
	case installerColours && behind:
		return esc + "43m"
	case installerColours:
		return esc + "33m"
	case behind:
		return bgGray
	}
	return fgWhite
}

func virtualTerminal() bool {
	var kind byte
	return ttyIoctl(0x4B33 /* KDGKBTYPE */, unsafe.Pointer(&kind)) == nil
}

func ttyIoctl(req uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, os.Stdin.Fd(), req, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

// The kernel's fonts have no characters with a thin line along one side, so
// fourteen that nothing here uses (faces, card suits, signs and notes of the old
// PC character set) become what the window is drawn with. Characters from
// U+F000 on name places in the console's font.
const (
	edgeTop    = "\uf001" // a line along the upper side
	edgeBottom = "\uf002" // the lower
	edgeLeft   = "\uf003" // the left
	edgeRight  = "\uf005" // the right
	tipLit     = "\uf009" // the window's upper left corner, in the row above
	tipShade   = "\uf00a" // and its lower right one, in the row below
	// The ring around the window has its lines inside characters, across
	// and down, and a character for each corner.
	ringTop         = "\uf006"
	ringBottom      = "\uf008"
	ringLeft        = "\uf00b"
	ringRight       = "\uf00c"
	ringTopLeft     = "\uf00d"
	ringTopRight    = "\uf00e"
	ringBottomLeft  = "\uf00f"
	ringBottomRight = "\uf013"
)

// fontOp is the kernel's struct console_font_op.
type fontOp struct {
	op, flags, width, height, charcount uint32
	data                                *byte
}

const (
	kdFontOp         = 0x4B72
	kdFontSet        = 0
	kdFontGet        = 1
	kdFontSetDefault = 2
	// A font is handed over with 32 rows for each character.
	fontRows = 32
)

// loadEdges puts the edge characters into the console's font. Where that
// does not work, the window is drawn with the usual lines.
func loadEdges() bool {
	data := make([]byte, 512*fontRows*4)
	op := fontOp{op: kdFontGet, width: 32, height: fontRows, charcount: 512, data: &data[0]}
	if ttyIoctl(kdFontOp, unsafe.Pointer(&op)) != nil || !drawEdges(data, int(op.width), int(op.height), int(op.charcount)) {
		return false
	}
	op.op, op.flags = kdFontSet, 0
	fontWidth, fontHeight = int(op.width), int(op.height)
	return ttyIoctl(kdFontOp, unsafe.Pointer(&op)) == nil
}

// dots is a rectangle on the screen.
type dots struct{ x, y, w, h int }

// cornerDots are the ends of the ring's lit lines that its upper right and
// lower left character leave out, for a window of rows by cols characters
// with its first one at top, left.
func cornerDots(top, left, rows, cols, w, h int) []dots {
	x1, x2, y1, y2 := ringLines(w, h)
	line := lineWidth(h)
	return []dots{
		{(left + cols - 2) * w, top*h + y1, x2, line},
		{(left+1)*w + x1, (top + rows - 1) * h, line, y2},
	}
}

// closeCorners draws them, in white, into the screen's memory. Where that
// is not to be had, the two lines end a little before the corner.
func closeCorners(at []dots) {
	var tty syscall.Stat_t
	var state struct{ active, signal, state uint16 }
	if syscall.Fstat(int(os.Stdin.Fd()), &tty) != nil || ttyIoctl(0x5603 /* VT_GETSTATE */, unsafe.Pointer(&state)) != nil ||
		uint64(state.active) != tty.Rdev&0xff {
		return // another terminal is on the screen
	}
	if b, err := os.ReadFile("/sys/class/graphics/fbcon/rotate"); err != nil || strings.TrimSpace(string(b)) != "0" {
		return
	}
	fb, err := os.OpenFile("/dev/fb0", os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer fb.Close()
	size := func(name string) (n int) {
		b, _ := os.ReadFile("/sys/class/graphics/fb0/" + name)
		_, _ = fmt.Sscan(string(b), &n)
		return n
	}
	var pan [2]int // the first dot shown: "0,0" unless the console scrolls by it
	b, _ := os.ReadFile("/sys/class/graphics/fb0/pan")
	_, _ = fmt.Sscanf(string(b), "%d,%d", &pan[0], &pan[1])
	depth, stride := size("bits_per_pixel")/8, size("stride")
	if depth < 2 || depth > 4 || stride < 1 {
		return
	}
	for _, d := range at {
		white := bytes.Repeat([]byte{0xff}, d.w*depth)
		for y := d.y; y < d.y+d.h; y++ {
			_, _ = fb.WriteAt(white, int64((y+pan[1])*stride+(d.x+pan[0])*depth))
		}
	}
}

func lineWidth(h int) int { return max(1, h/16) }

// ringLines is where the ring's lines begin inside their characters of w by
// h dots: from the left at both sides, and from above at the top and the
// bottom. The strip outside is 5/8 of a row high and, a character being half
// as wide as it is high, 5/4 of a column wide.
func ringLines(w, h int) (left, right, top, bottom int) {
	strip := h * 5 / 8
	return strip - w, 2*w - strip - lineWidth(h), strip, h - strip - lineWidth(h)
}

// drawEdges draws the edge characters into a font of w by h dots.
func drawEdges(font []byte, w, h, chars int) bool {
	rowLen := (w + 7) / 8
	if w < 4 || h < 8 || h > fontRows || chars < 32 || len(font) < chars*fontRows*rowLen {
		return false
	}
	line := lineWidth(h)
	x1, x2, y1, y2 := ringLines(w, h)
	on := func(v, at int) bool { return v >= at && v < at+line }
	for _, g := range []struct {
		char string
		dot  func(x, y int) bool
	}{
		{edgeTop, func(_, y int) bool { return on(y, 0) }},
		{edgeBottom, func(_, y int) bool { return on(y, h-line) }},
		{edgeLeft, func(x, _ int) bool { return on(x, 0) }},
		{edgeRight, func(x, _ int) bool { return on(x, w-line) }},
		{tipLit, func(x, y int) bool { return on(x, w-line) && on(y, h-line) }},
		{tipShade, func(x, y int) bool { return on(x, 0) && on(y, 0) }},
		{ringTop, func(_, y int) bool { return on(y, y1) }},
		{ringBottom, func(_, y int) bool { return on(y, y2) }},
		{ringLeft, func(x, _ int) bool { return on(x, x1) }},
		{ringRight, func(x, _ int) bool { return on(x, x2) }},
		{ringTopLeft, func(x, y int) bool { return on(x, x1) && y >= y1 || on(y, y1) && x >= x1 }},
		{ringBottomRight, func(x, y int) bool { return on(x, x2) && y < y2+line || on(y, y2) && x < x2+line }},
		// Where a lit and a shaded line meet, the character has the shaded
		// one: it cannot have both. closeCorners adds the rest.
		{ringTopRight, func(x, y int) bool { return on(x, x2) && y >= y1 }},
		{ringBottomLeft, func(x, y int) bool { return on(y, y2) && x >= x1 }},
	} {
		at := int([]rune(g.char)[0]-0xf000) * fontRows * rowLen
		dots := font[at : at+fontRows*rowLen]
		for i := range dots {
			dots[i] = 0
		}
		for y := range h {
			for x := range w {
				if g.dot(x, y) {
					dots[y*rowLen+x/8] |= 0x80 >> (x % 8)
				}
			}
		}
	}
	return true
}

// The installer's window lies a little lower than what is around it: a ring
// of tiles, like around a pool, and a narrow strip outside. They are lighter
// than the window, and every edge is lit from the upper left.
//
// tiledWindow draws it with the characters of loadEdges. body begins and
// ends with an empty line, which carry the inner edges. With high, the title
// has a row above it, and one more is below the window.
func tiledWindow(title string, body []string, w int, high bool) []string {
	const lit, shade = fgWhite, fgDarkGray
	tile := reset + esc + "46m"
	in := w + 2 // a column at each side of the text
	blank := func(n int) string { return strings.Repeat(" ", n) }
	row := func(s string) string { return tile + lit + " " + ringLeft + s + tile + shade + ringRight + " " }
	mid := in + 2 // and one of the ring at each side of that
	out := []string{tile + lit + " " + ringTopLeft + strings.Repeat(ringTop, mid) + tile + shade + ringTopRight + " "}
	if high {
		out = append(out, row(tile+blank(mid)))
	}
	out = append(out,
		row(tile+fgBlueDark+"  "+fit(title, w)+"  "),
		row(tile+blank(mid)))
	for i, l := range body {
		text := normalizeDialogLine(" " + fit(l, w) + " ")
		switch {
		case l == boxSep:
			text = dlgGround + shade + strings.Repeat("─", in)
		case i == 0 && l == "":
			text = dlgGround + shade + strings.Repeat(edgeTop, in)
		case i == len(body)-1 && l == "":
			text = dlgGround + lit + strings.Repeat(edgeBottom, in)
		}
		out = append(out, row(tile+shade+edgeRight+text+tile+lit+edgeLeft))
	}
	if high {
		out = append(out, row(tile+blank(mid)))
	}
	return append(out, tile+shade+" "+ringBottomLeft+strings.Repeat(ringBottom, mid)+ringBottomRight+" ")
}

// linedWindow draws the same window with box characters, for terminals that
// keep their own colours and font. It is one grey all over there.
func linedWindow(title string, body []string, w int) []string {
	const lit, shade = fgWhite, fgDarkGray
	line := func(n int) string { return strings.Repeat("─", n) }
	row := func(s string) string { return dlgGround + lit + "│" + s + dlgGround + shade + "│" }
	in := w + 2
	out := []string{
		dlgGround + lit + "┌" + line(in+4) + shade + "┐",
		row(dlgBody + "   " + fgBlueDark + fit(title, w) + "   "),
		row(" " + shade + "┌" + line(in) + lit + "┐ "),
	}
	for _, l := range body {
		text := normalizeDialogLine(" " + fit(l, w) + " ")
		if l == boxSep {
			text = line(in)
		}
		out = append(out, row(" "+shade+"│"+text+dlgGround+lit+"│ "))
	}
	return append(out,
		row(" "+shade+"└"+lit+line(in)+"┘ "),
		dlgGround+lit+"└"+shade+line(in+4)+"┘")
}

// dialogWindow draws the window in at most rows rows, with room around the
// text and the title if there is any.
func dialogWindow(title string, body []string, w, rows int) []string {
	padded := append(append([]string{""}, body...), "")
	if !thinEdges {
		if win := linedWindow(title, padded, w); len(win) <= rows {
			return win
		}
		return linedWindow(title, body, w)
	}
	if win := tiledWindow(title, padded, w, true); len(win) <= rows {
		return win
	}
	if win := tiledWindow(title, padded, w, false); len(win) <= rows {
		return win
	}
	return tiledWindow(title, body, w, false)
}

// dlgEdge is the largest number of columns between the edge of the
// installer's window and the text in it.
const dlgEdge = 4

// dialogLayout is the window for a terminal of rows by cols and its place.
func dialogLayout(rows, cols int, title string, body []string) (win []string, top, left int) {
	win = dialogWindow(title, body, dialogWidth(cols)-4, rows-2)
	return win, max(1, 1+(rows-2-len(win))/2), (cols - visLen(win[0])) / 2
}

// writeDialog writes a whole screen of the installer to the terminal.
func writeDialog(rows, cols int, banner, title string, body []string, footer string, fullClear, raw bool) {
	writeFrame(dialogFrameSized(rows, cols, banner, title, body, footer, fullClear), raw)
	if win, top, left := dialogLayout(rows, cols, title, body); installerColours && thinEdges && top+len(win) < rows {
		closeCorners(cornerDots(top, left, len(win), visLen(win[0]), fontWidth, fontHeight))
	}
}

// dialogFrameSized draws a whole screen of the installer: the bar at the
// top with the step (after "|" in banner) at the right, the window in the
// middle, and the keys at the bottom. When fullClear is false it overwrites
// the previous one in place, without flicker.
func dialogFrameSized(rows, cols int, banner, title string, body []string, footer string, fullClear bool) string {
	rows, cols = max(rows, 12), max(cols, 18+2*dlgEdge)
	win, top, left := dialogLayout(rows, cols, title, body)
	winW := visLen(win[0])
	right := cols - left - winW

	page := reset + backdropColour()
	blank := func(n int) string { return page + strings.Repeat(" ", max(0, n)) }
	var b strings.Builder
	if fullClear {
		b.WriteString(clear)
	} else {
		b.WriteString(home)
	}
	for r := 0; r < rows; r++ {
		i := r - top
		switch {
		case r == 0:
			b.WriteString(dialogBanner(banner, cols))
		case r == rows-1:
			b.WriteString(page + fgWhite + fit("  "+footer, cols))
		case i >= 0 && i < len(win) && thinEdges:
			b.WriteString(blank(left-1) + fgWhite + edgeRight + win[i])
			b.WriteString(page + fgBlack + edgeLeft + blank(right-1))
		case i >= 0 && i < len(win):
			b.WriteString(blank(left) + win[i] + blank(right))
		case i == -1 && thinEdges:
			b.WriteString(blank(left-1) + fgWhite + tipLit + strings.Repeat(edgeBottom, winW) + blank(right))
		case i == len(win) && thinEdges:
			b.WriteString(blank(left) + fgBlack + strings.Repeat(edgeTop, winW) + tipShade + blank(right-1))
		default:
			b.WriteString(blank(cols))
		}
		b.WriteString(reset)
		if r < rows-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// dialogBanner is the installer's top bar.
func dialogBanner(banner string, cols int) string {
	name, step, _ := strings.Cut(banner, "|")
	name, step = strings.TrimSpace(name), strings.TrimSpace(step)
	l := "  ◆ " + name
	gap := cols - visLen(l) - visLen(step) - 2
	if step == "" || gap < 2 {
		return bannerColour() + fit(l, cols)
	}
	return bannerColour() + l + strings.Repeat(" ", gap) + step + "  "
}
