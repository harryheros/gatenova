package console

import (
	"os"
	"strings"
	"testing"
	"time"
)

// installerScreens are the installer's screens at their fullest.
func installerScreens(w int) map[string][]string {
	plan := []string{"Disk: /dev/nvme0n1 (953.9 GiB · Samsung SSD 990 · NVME)", "", dlgBlue("Partition layout"),
		"  Boot        512 MiB   Boot loader and kernel", "  System A    1.5 GiB   GateNova 1.4.0, read-only",
		"  System B    1.5 GiB   Empty, for updates", "  Settings    The rest  Created on first boot", "",
		dlgRed("All data on /dev/nvme0n1 will be erased."), "",
		formatButtonRow([]button{{Label: "Back"}, {Label: "Install"}}, 1, w, false)}
	steps := []progressStep{{Label: "Prepare the partition layout", State: stepDone},
		{Label: "Write the boot partition and system A", State: stepRunning}, {Label: "Finish writing to the disk"}}
	return map[string][]string{
		"Welcome":              buildDialogMenuLines([]string{"System: 4 CPU · 7.8 GiB RAM · 2 NICs · 1 target disk"}, installerWelcomeItems(), 0, w),
		"Confirm installation": plan,
		"Installing GateNova":  append([]string{"Disk:     /dev/nvme0n1", "Version:  GateNova 1.4.0", ""}, progressLines(steps, 2, 83*time.Second, 61)...),
	}
}

func setColours(t *testing.T, colours, edges bool) {
	c, e := installerColours, thinEdges
	installerColours, thinEdges = colours, edges
	t.Cleanup(func() { installerColours, thinEdges = c, e })
}

// Every row of every screen fills the terminal exactly, with the window's
// edges in line, and nothing is cut off on a 25-row console.
func TestInstallerScreensFit(t *testing.T) {
	for _, vt := range []bool{false, true} {
		setColours(t, vt, vt)
		for _, size := range [][2]int{{24, 80}, {25, 80}, {30, 100}, {50, 160}, {25, 60}} {
			rows, cols := size[0], size[1]
			for title, body := range installerScreens(dialogWidth(cols) - 4) {
				out := dialogFrameSized(rows, cols, "GateNova 1.4.0 Installer | 1 / 5  Welcome", title, body, "Enter Select", true)
				plain := strings.Split(stripANSI(out), "\n")
				if len(plain) != rows {
					t.Fatalf("%s at %dx%d: %d rows", title, rows, cols, len(plain))
				}
				for i, l := range plain {
					if visLen(l) != cols {
						t.Errorf("%s at %dx%d: row %d is %d wide: %q", title, rows, cols, i, visLen(l), l)
					}
				}
				all := strings.Join(plain, "\n")
				whole := strings.Count(all, "┌") == 2 && strings.Count(all, "┘") == 2
				if ring := dialogWidth(cols); vt { // the ring above and below, and the edge below it all
					whole = strings.Contains(all, ringTopLeft+strings.Repeat(ringTop, ring)+ringTopRight) &&
						strings.Contains(all, ringBottomLeft+strings.Repeat(ringBottom, ring)+ringBottomRight) &&
						strings.Contains(all, strings.Repeat(edgeTop, ring+4))
				}
				if !whole {
					t.Errorf("%s at %dx%d: the window is cut off:\n%s", title, rows, cols, all)
				}
				for _, l := range body {
					if s := strings.TrimSpace(stripANSI(l)); cols >= 80 && !strings.Contains(all, s) {
						t.Errorf("%s at %dx%d: %q is missing", title, rows, cols, s)
					}
				}
				for _, want := range []string{"GateNova 1.4.0 Installer", "1 / 5  Welcome", "Enter Select", title} {
					if !strings.Contains(all, want) {
						t.Errorf("%s at %dx%d: %q is missing", title, rows, cols, want)
					}
				}
			}
		}
	}
}

// Only a virtual terminal gets the palette and the font's own characters:
// on a serial line they would show as text.
func TestInstallerOnOtherTerminals(t *testing.T) {
	enterInstaller() // the test's standard input is no virtual terminal
	if installerColours || thinEdges {
		t.Fatal("the installer took this for a virtual terminal")
	}
	out := dialogFrameSized(25, 80, "GateNova Installer", "Welcome", []string{"x"}, "Enter", true)
	for _, bad := range []string{"\033]", edgeTop, edgeBottom, edgeLeft, edgeRight, ringTop, ringBottomRight, "38;5;", "48;5;", "48;2;"} {
		if strings.Contains(out, bad) {
			t.Errorf("the screen for other terminals has %q", bad)
		}
	}
}

// What stands behind something is one of the first eight colours, the only
// ones that can, and the installer's own backdrop is not the chosen line's.
func TestInstallerPalette(t *testing.T) {
	setColours(t, true, true)
	if backdropColour() == bgBlue || installerPalette[4] == installerPalette[5] {
		t.Error("the chosen line does not stand out from the backdrop")
	}
	if installerPalette[6] <= installerPalette[7] {
		t.Error("the ring is not lighter than the window")
	}
	setColours(t, false, false)
	if backdropColour() != bgBlue {
		t.Error("other terminals do not get a blue backdrop")
	}
}

// The name is on a bar of its own colour from edge to edge, on every terminal.
func TestInstallerBar(t *testing.T) {
	for _, vt := range []bool{false, true} {
		setColours(t, vt, vt)
		top, _, _ := strings.Cut(dialogFrameSized(25, 80, "GateNova 1.4.0 Installer | 1 / 5  Welcome", "Welcome", []string{"x"}, "Enter", true), "\n")
		if !strings.Contains(top, bannerColour()) || strings.Contains(top, backdropColour()) {
			t.Errorf("the bar does not stand out from the backdrop: %q", top)
		}
	}
}

// The places taken in the font are not those of characters shown elsewhere:
// the console menu comes after the installer, with the same font.
func TestEdgesTakeUnusedPlaces(t *testing.T) {
	inUse := map[rune]string{0x04: "◆", 0x07: "•", 0x10: "►", 0x18: "↑", 0x19: "↓", 0x1a: "→", 0x1b: "←"}
	seen := map[string]bool{}
	for _, char := range []string{edgeTop, edgeBottom, edgeLeft, edgeRight, tipLit, tipShade, ringTop, ringBottom,
		ringLeft, ringRight, ringTopLeft, ringTopRight, ringBottomLeft, ringBottomRight} {
		at := []rune(char)[0] - 0xf000
		if inUse[at] != "" || at < 1 || at > 31 {
			t.Errorf("%q takes the place of %q", char, inUse[at])
		}
		if seen[char] {
			t.Errorf("%q is taken twice", char)
		}
		seen[char] = true
	}
}

// What the two corner characters leave out ends where they begin.
func TestCornerDots(t *testing.T) {
	const w, h, top, left, rows, cols = 16, 32, 5, 4, 15, 72
	x1, x2, y1, y2 := ringLines(w, h)
	d := cornerDots(top, left, rows, cols, w, h)
	if want := (dots{(left + cols - 2) * w, top*h + y1, x2, 2}); d[0] != want {
		t.Errorf("upper right: %v, want %v", d[0], want)
	}
	if want := (dots{(left+1)*w + x1, (top + rows - 1) * h, 2, y2}); d[1] != want {
		t.Errorf("lower left: %v, want %v", d[1], want)
	}
	if strip := y1; strip != 20 || x1+w != 20 {
		t.Errorf("the strip is %d high and %d wide, want 20", strip, x1+w)
	}
}

// A Linux console keeps the brightness of the last colour until a reset:
// after a line of the frame, black text would turn grey.
func TestDialogTextAfterReset(t *testing.T) {
	if s := normalizeDialogLine("x"); !strings.HasPrefix(s, reset+dlgBody) {
		t.Errorf("%q does not begin with a reset", s)
	}
}

func TestDrawEdges(t *testing.T) {
	for _, c := range []struct{ w, h, line int }{{8, 16, 1}, {16, 32, 2}, {12, 22, 1}} {
		rowLen := (c.w + 7) / 8
		font := make([]byte, 256*fontRows*rowLen)
		if !drawEdges(font, c.w, c.h, 256) {
			t.Fatalf("%dx%d: refused", c.w, c.h)
		}
		count := func(char string) (n int) {
			at := int([]rune(char)[0]-0xf000) * fontRows * rowLen
			for y := 0; y < fontRows; y++ {
				for x := 0; x < c.w; x++ {
					if font[at+y*rowLen+x/8]&(0x80>>(x%8)) != 0 {
						n++
					}
				}
			}
			return n
		}
		across, up := c.w*c.line, c.h*c.line
		x1, x2, y1, y2 := ringLines(c.w, c.h)
		if x1 != c.w-x2-c.line || y1 != c.h-y2-c.line || x1 < 0 || y2 < 0 {
			t.Errorf("%dx%d: the strip is not as wide on all sides: %d %d %d %d", c.w, c.h, x1, x2, y1, y2)
		}
		whole := c.line * (c.w - x1 + c.h - y1 - c.line) // a corner with both its lines
		for char, want := range map[string]int{edgeTop: across, edgeBottom: across, edgeLeft: up, edgeRight: up,
			tipLit: c.line * c.line, tipShade: c.line * c.line, ringTop: across, ringBottom: across, ringLeft: up, ringRight: up,
			ringTopLeft: whole, ringBottomRight: whole, ringTopRight: whole - c.line*x2, ringBottomLeft: whole - c.line*y2} {
			if got := count(char); got != want {
				t.Errorf("%dx%d %q: %d dots, want %d", c.w, c.h, char, got, want)
			}
		}
	}
	if drawEdges(make([]byte, 100), 8, 16, 256) || drawEdges(make([]byte, 1<<20), 8, 64, 256) {
		t.Error("a font it cannot handle was changed")
	}
}

// The machine's screen shows the characters of the old PC set, and a block
// for all others. (The rounded corners are for SSH only.)
func TestConsoleFontHasTheCharacters(t *testing.T) {
	const has = "◆►↑↓←→·•°█▌░▒▓─│┌┐└┘├┤┬┴┼╭╮╰╯"
	for _, file := range []string{"console.go", "install.go", "screen.go", "tui.go"} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			code, _, _ := strings.Cut(line, "//")
			for _, r := range code {
				if r > 126 && !strings.ContainsRune(has, r) {
					t.Errorf("%s:%d: %q (%U) is not in the console's font", file, i+1, r, r)
				}
			}
		}
	}
}
