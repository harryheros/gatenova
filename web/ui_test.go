package web

import (
	"fmt"
	"image/png"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Every page the app can show has an entry in the menu list, and every
// entry leads to a page.
func TestEveryPageIsInTheMenu(t *testing.T) {
	app := read(t, "src/App.svelte")
	start := strings.Index(app, "const routes")
	end := strings.Index(app[start:], "\n  }") + start
	var routes []string
	for _, m := range regexp.MustCompile(`'(/[^']*)':`).FindAllStringSubmatch(app[start:end], -1) {
		routes = append(routes, m[1])
	}
	var menu []string
	for _, m := range regexp.MustCompile(`path: '(/[^']*)'`).FindAllStringSubmatch(read(t, "src/lib/nav.ts"), -1) {
		menu = append(menu, m[1])
	}
	slices.Sort(routes)
	slices.Sort(menu)
	if len(routes) < 20 || !slices.Equal(routes, menu) {
		t.Fatalf("pages %v\nmenu  %v", routes, menu)
	}
}

// Both menus are drawn from that one list, so a page added to it shows up
// in the side menu and in the top menu alike.
func TestBothMenusDrawnFromTheList(t *testing.T) {
	link := regexp.MustCompile(`href="#/[a-z]`)
	for _, f := range []string{"src/components/Sidebar.svelte", "src/components/TopMenu.svelte"} {
		src := read(t, f)
		if !strings.Contains(src, "import { nav") || !strings.Contains(src, "{#each nav as g") || !strings.Contains(src, "{#each g.items") {
			t.Errorf("%s does not draw every group and page from lib/nav", f)
		}
		if link.MatchString(src) {
			t.Errorf("%s links a page directly instead of through lib/nav", f)
		}
	}
}

// The appearance choices sit in the account menu, which both layouts show
// on a desktop; on a phone (no account menu) the drawer keeps them.
func TestAppearanceReachableInEveryLayout(t *testing.T) {
	top := read(t, "src/components/Topbar.svelte")
	menu := top[strings.Index(top, `<div class="menu card">`):]
	menu = menu[:strings.Index(menu, "{/if}\n  </div>\n</header>")]
	for _, want := range []string{"setTheme(m)", "setLayout(l)", "Account and password", "Sign out"} {
		if !strings.Contains(menu, want) {
			t.Errorf("account menu lacks %s", want)
		}
	}
	if strings.Contains(top[:strings.Index(top, `<div class="menu-wrap">`)], "{#if top}\n  <div class=\"menu-wrap\">") {
		t.Error("the account menu must not depend on the layout")
	}
	side := read(t, "src/components/Sidebar.svelte")
	if !strings.Contains(side, "setTheme(m)") || !regexp.MustCompile(`max-width: 760px\)[^{]*\{ \.signout, \.appear \{ display: flex; \}`).MatchString(side) {
		t.Error("the phone drawer must keep the colour choice and sign-out")
	}
	theme := read(t, "src/lib/theme.svelte.ts")
	if !strings.Contains(theme, "return 'side'") || !strings.Contains(theme, "dataset.layout") {
		t.Error("the side menu is the default, set on <html> before the app draws")
	}
}

// Motion follows the data and stops for people who ask for less of it:
// any component that animates from script honours prefers-reduced-motion.
func TestScriptedMotionHonoursReducedMotion(t *testing.T) {
	motion := regexp.MustCompile(`requestAnimationFrame|new Tween|\banimate:[a-z]|\b(transition|in|out):[a-z]`)
	found := 0
	err := filepath.WalkDir("src", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".svelte") {
			return err
		}
		src := read(t, path)
		if !motion.MatchString(src) {
			return nil
		}
		found++
		if !strings.Contains(src, "prefersReducedMotion") {
			t.Errorf("%s animates without checking prefersReducedMotion", path)
		}
		return nil
	})
	if err != nil || found < 2 { // TopDevices and the dashboard
		t.Fatalf("%v; %d animated components found", err, found)
	}
}

// Red, orange and green report a state on a router (down, warning, up), so
// icon tiles use cool colours only; a tile is red only to say "offline".
func TestIconTilesKeepStateColoursForState(t *testing.T) {
	nav := read(t, "src/lib/nav.ts")
	tints := regexp.MustCompile(`tint: '(\w+)'`).FindAllStringSubmatch(nav, -1)
	if len(tints) == 0 {
		t.Fatal("no tints in the menu")
	}
	for _, m := range tints {
		if m[1] == "red" || m[1] == "orange" || m[1] == "green" || m[1] == "pink" || m[1] == "yellow" {
			t.Errorf("menu tile tinted %s, a state colour", m[1])
		}
	}
	files, _ := filepath.Glob("src/**/*.svelte")
	more, _ := filepath.Glob("src/*/*.svelte")
	for _, f := range append(files, more...) {
		for _, m := range regexp.MustCompile(`tile (green|orange|pink|yellow)\b`).FindAllString(read(t, f), -1) {
			t.Errorf("%s: %q uses a state colour for an icon tile", f, m)
		}
	}
}

// A section has one icon wherever it stands for that section: in the menus,
// the banner, the map and the services card. An unknown name would quietly
// draw the Dashboard's.
func TestSectionIcons(t *testing.T) {
	marks := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^    (\w+): \[$`).FindAllStringSubmatch(readSrc(t, "src/components/SectionIcon.svelte"), -1) {
		marks[m[1]] = true
	}
	files, _ := filepath.Glob("src/*/*.svelte")
	used := 0
	for _, f := range files {
		for _, m := range regexp.MustCompile(`<SectionIcon name="(\w+)"`).FindAllStringSubmatch(readSrc(t, f), -1) {
			used++
			if !marks[m[1]] {
				t.Errorf("%s: no section icon named %q", f, m[1])
			}
		}
	}
	for _, m := range regexp.MustCompile(`icon: '(\w+)'`).FindAllStringSubmatch(readSrc(t, "src/lib/nav.ts"), -1) {
		if !marks[m[1]] {
			t.Errorf("menu: no section icon named %q", m[1])
		}
	}
	if used < 20 {
		t.Errorf("found only %d section icons", used)
	}
	// Names chosen in code: the kind of a device and the role of a network.
	kinds := regexp.MustCompile(`, '(\w+)'\],?\n`).FindAllStringSubmatch(readSrc(t, "src/lib/devices.ts"), -1)
	roles := regexp.MustCompile(`icon: '(\w+)'`).FindAllStringSubmatch(readSrc(t, "src/lib/net.ts"), -1)
	if len(kinds) < 10 || len(roles) < 3 {
		t.Fatalf("found %d kinds of device and %d roles", len(kinds), len(roles))
	}
	for _, m := range append(append(kinds, roles...), []string{"", "devices"}) {
		if !marks[m[1]] {
			t.Errorf("no section icon named %q for a device or network", m[1])
		}
	}
	d := readSrc(t, "src/pages/Dashboard.svelte")
	for _, tiles := range []string{`class="chip`, `class="sic"`} {
		for _, part := range strings.Split(d, tiles)[1:] {
			if i := strings.Index(part, "<Icon "); i >= 0 && i < 120 {
				t.Errorf("a %s tile still has a single-line icon: %.90s", tiles, part)
			}
		}
	}
	for _, f := range files {
		for _, m := range regexp.MustCompile(`<SectionIcon name="globe" size=\{(\d+)\}`).FindAllStringSubmatch(readSrc(t, f), -1) {
			if strings.ContainsAny(m[1][len(m[1])-1:], "02468") {
				t.Errorf("%s: globe of %s pixels: its middle lines blur at an even size", f, m[1])
			}
		}
	}
	if strings.Contains(readSrc(t, "src/components/CommandTopo.svelte"), "<Icon ") {
		t.Error("the map mixes in single-line icons")
	}
}

// The two columns of the administration page end on one line, and nothing
// stands below the shorter one: the certificate runs across the page, or
// fills the left column for a viewer, who sees less there.
func TestAdministrationColumns(t *testing.T) {
	s := readSrc(t, "src/pages/SysAdmin.svelte")
	left := between(t, s, `<div class="lcol">`, `<div class="rcol">`)
	right := between(t, s, `<div class="rcol">`, `{#if isAdmin}
      {@render certCard()}`)
	if !strings.Contains(left, "{#if !isAdmin}{@render certCard()}{/if}") || strings.Contains(right, "certCard") {
		t.Error("the certificate is in the wrong place")
	}
	if n := strings.Count(s, "{@render certCard()}"); n != 2 {
		t.Errorf("the certificate is placed %d times, want 2 (one per role)", n)
	}
	if strings.Contains(s, "gap: 18px; align-items: start; }") || !strings.Contains(s, ".lcol > :global(:last-child), .rcol > :last-child { flex: 1 0 auto; }") {
		t.Error("the columns do not end on one line")
	}
}

func between(t *testing.T, s, from, to string) string {
	t.Helper()
	i := strings.Index(s, from)
	if i < 0 {
		t.Fatalf("no %q", from)
	}
	j := strings.Index(s[i:], to)
	if j < 0 {
		t.Fatalf("no %q after %q", to, from)
	}
	return s[i : i+j]
}

// The phone map's lines end at a fixed distance from the logo. Drawn in one
// picture stretched to the card, they ended 0 to 70 pixels away from it,
// depending on the width of the screen.
func TestPhoneMapLines(t *testing.T) {
	s := readSrc(t, "src/components/NetworkPulse.svelte")
	if strings.Contains(s, "preserveAspectRatio") || strings.Contains(s, "viewBox") {
		t.Error("the lines stretch with the screen, and the logo does not")
	}
	if n := strings.Count(s, "calc(var(--port) + 19px)"); n != 2 {
		t.Errorf("%d lines start at a port's edge, want 2", n)
	}
}

// A highlight along the top of a selected button must not cover its border.
// In one box-shadow the first layer is on top.
func TestHighlightBelowBorder(t *testing.T) {
	files, _ := filepath.Glob("src/*/*.svelte")
	css, _ := filepath.Glob("src/*.css")
	over := regexp.MustCompile(`box-shadow:[^;}]*inset 0 (?:0?\.5|1)px[^;}]*inset 0 0 0 1`)
	for _, f := range append(files, css...) {
		if m := over.FindString(readSrc(t, f)); m != "" {
			t.Errorf("%s: a highlight lies over a border: %s", f, m)
		}
	}
}

// The light under the pointer is stronger on a plain button than on the light
// theme's primary one, whose label is white: that one's halo grows instead.
func TestButtonLight(t *testing.T) {
	css := readSrc(t, "src/app.css")
	if !strings.Contains(css, ".btn:hover:not(:disabled)::after, .seg button:hover::after { opacity: .8; }") {
		t.Error("no light on a hovered button")
	}
	if n := strings.Count(css, "--glow-primary:"); n != 3 {
		t.Errorf("--glow-primary set %d times, want 3 (light, dark, system dark)", n)
	}
	if n := strings.Count(css, "--glow-tile:"); n != 3 {
		t.Errorf("--glow-tile set %d times, want 3", n)
	}
	if !strings.Contains(readSrc(t, "src/glass.css"), `html[data-glass="on"] .hb-chips a.chip:hover {`) {
		t.Error("the light on the banner's states does not follow the pointer")
	}
	if n := strings.Count(css, "--glow-accent-hover:"); n != 3 {
		t.Errorf("--glow-accent-hover set %d times, want 3", n)
	}
	if !strings.Contains(css, "--glow-primary: rgba(255, 255, 255, 0.14);") {
		t.Error("the light theme's primary button washes out its white label")
	}
}

// A device with no name of its own and no known maker shows its MAC
// address, as most routers do, and the list in address order is in the
// order of the addresses alone: 192.168.1.2 before 192.168.1.10, whether
// the device is active, idle or offline.
func TestDeviceNamesAndOrder(t *testing.T) {
	got := node(t, `
		const { deviceName, byAddress } = await import('./src/lib/devices.ts')
		const d = (o) => ({ hostname: '', vendor: '', mac: 'aa:bb:cc:dd:ee:ff', ip: '', state: 'active', ...o })
		const names = [d({ hostname: 'nas' }), d({ vendor: 'Intel' }), d({ vendor: 'Private MAC' }), d({}), d({ mac: '' })].map(deviceName)
		const list = [d({ ip: '192.168.1.10' }), d({ ip: '192.168.1.2', state: 'offline' }), d({ ip: '' }), d({ ip: '10.0.0.5', state: 'idle' }), d({ ip: '192.168.1.3' })]
		console.log(JSON.stringify([names, list.sort(byAddress).map(x => x.ip)]))
	`)
	want := `[["nas","Intel","aa:bb:cc:dd:ee:ff","aa:bb:cc:dd:ee:ff","Unknown device"],["10.0.0.5","192.168.1.2","192.168.1.3","192.168.1.10",""]]`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// The banner shows what the firewall blocked today in place of the traffic
// shaper, which most connections never need; the shaper keeps its tile
// among the services, under the name the menu gives it.
func TestBannerBlockedToday(t *testing.T) {
	d := readSrc(t, "src/pages/Dashboard.svelte")
	chips := between(t, d, `<div class="hb-chips">`, `</section>`)
	if !strings.Contains(chips, "compact(s.firewall.blocked_today)") || strings.Contains(chips, "QoS") {
		t.Error("the banner does not show today's blocked packets in place of QoS")
	}
	if strings.Contains(d, "<b>QoS</b>") || !strings.Contains(d, "<b>Shaper</b>") {
		t.Error("the services tile is not named after the Traffic Shaper")
	}
}

// Svelte drops the space at the start of an element's text, so a word
// split around an inline element ran together ("BlockedToday"): the space
// goes in as &nbsp; or {' '}.
func TestNoLeadingSpaceInInlineText(t *testing.T) {
	re := regexp.MustCompile(`[A-Za-z]<(i|span|b|em|strong|small)\b[^>]*> [A-Za-z]`)
	files, _ := filepath.Glob("src/*/*.svelte")
	for _, f := range files {
		if m := re.FindString(readSrc(t, f)); m != "" {
			t.Errorf("%s: %q loses its space", filepath.Base(f), m)
		}
	}
}

// node runs a snippet of TypeScript against the UI's lib files; the test
// is skipped where Node is not installed.
func node(t *testing.T, script string) string {
	t.Helper()
	bin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	cmd := exec.Command(bin, "--experimental-strip-types", "--no-warnings", "--input-type=module", "-e", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// With only a few points (right after the dashboard opens) the chart's
// time labels were drawn on top of each other.
func TestChartTimeLabelsNeverOverlap(t *testing.T) {
	got := node(t, `
		const { labelIndexes } = await import('./src/lib/chart.ts')
		const res = []
		for (const count of [0, 1, 2, 3, 4, 7, 60, 300]) for (const width of [200, 500, 900, 1400]) {
			const idx = labelIndexes(count, width)
			const px = idx.map(i => count > 1 ? i / (count - 1) * width : 0)
			for (let k = 1; k < idx.length; k++) {
				if (idx[k] <= idx[k - 1]) res.push('repeat ' + count + '/' + width)
				if (px[k] - px[k - 1] < 100) res.push('crowded ' + count + '/' + width)
			}
			if (count >= 2 && (idx[0] !== 0 || idx[idx.length - 1] !== count - 1)) res.push('ends ' + count + '/' + width)
			if (idx.length > 6) res.push('many ' + count + '/' + width)
		}
		console.log(res.join(' ') || 'ok')`)
	if got != "ok" {
		t.Error(got)
	}
}

func readSrc(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Picking a device in the top-bar search while the Devices page is open
// used to show the dashboard: the search cleared the route to force a
// reload, and setting the same address again changes nothing. The page
// now takes the device over itself.
func TestDeviceSearchStaysOnDevicesPage(t *testing.T) {
	if s := readSrc(t, "src/components/Search.svelte"); regexp.MustCompile(`app\.route\s*=`).MatchString(s) {
		t.Error("Search.svelte sets app.route; use go() and let the page react to app.deviceQuery")
	}
	if !regexp.MustCompile(`\$effect\(\(\) => \{ if \(app\.deviceQuery\)`).MatchString(readSrc(t, "src/pages/Devices.svelte")) {
		t.Error("Devices.svelte must watch app.deviceQuery in an $effect")
	}
}

// The countdown ring uses the window the router gave the change, not the
// setting (a LAN address change gets three minutes).
func TestConfirmRingUsesTheRealWindow(t *testing.T) {
	if !strings.Contains(readSrc(t, "src/components/ConfirmDialog.svelte"), "c?.seconds") {
		t.Error("ConfirmDialog does not use the confirm window from the router")
	}
}

// Nothing is shown as healthy before the router has been asked, and the
// worst problem is the one named.
func TestHealthHeadline(t *testing.T) {
	got := node(t, `
		const { headline, problems } = await import('./src/lib/health.ts')
		const ok = { id: 'internet', level: 'healthy', title: 'Internet connected' }
		const show = h => [h.level, h.title, h.sub, h.page].join(' / ')
		const s = { level: 'critical', checks: [ok,
			{ id: 'memory', level: 'warning', title: 'Memory running low' },
			{ id: 'dns', level: 'critical', title: 'Encrypted DNS is not answering', page: '/services/dns' } ] }
		console.log([
			headline(null).level,
			show(headline({ level: 'healthy', checks: [ok] })),
			show(headline({ level: 'warning', checks: [ok, { id: 'dns', level: 'warning', title: 'DNS is not encrypted right now', page: '/services/dns' }] })),
			show(headline(s)),
			show(headline({ level: 'critical', checks: [
				{ id: 'dns', level: 'critical', title: 'Encrypted DNS is not answering', page: '/services/dns' },
				{ id: 'internet', level: 'critical', title: 'Internet offline', detail: 'No line is answering health checks', page: '/routing/gateways' } ] })),
			show(headline({ level: 'critical', checks: [{ id: 'internet', level: 'critical', title: 'No internet line is enabled', page: '/interfaces/wan' }] })),
			show(headline({ level: 'warning', checks: [{ id: 'internet', level: 'warning', title: '1 of 2 lines down', page: '/routing/gateways' }] })),
			problems(s).length].join('\n'))`)
	want := strings.Join([]string{
		"unknown",
		"healthy / Network is healthy / No issues detected / /routing/gateways",
		// A DNS warning is not an outage.
		"warning / Network needs attention / DNS is not encrypted right now / /services/dns",
		"critical / Network issues detected / Encrypted DNS is not answering · 1 more / /services/dns",
		// Offline only from the internet check, and it comes first.
		"critical / Network is offline / No line is answering health checks · 1 more / /routing/gateways",
		"critical / Network is offline / No internet line is enabled / /interfaces/wan",
		"warning / Network needs attention / 1 of 2 lines down / /routing/gateways",
		"2"}, "\n")
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if strings.Contains(readSrc(t, "src/components/Sidebar.svelte"), ": true)") {
		t.Error("the sidebar still calls the router healthy before the status arrives")
	}
}

// Before signing in (first setup and the sign-in page) the appearance can
// be chosen too, and no username is filled in for the user.
func TestSignInPage(t *testing.T) {
	s := readSrc(t, "src/pages/Auth.svelte")
	if !strings.Contains(s, "<AppearanceSwitch />") {
		t.Error("the sign-in page has no appearance switch")
	}
	if regexp.MustCompile(`let user = \$state\('[^']+'\)`).MatchString(s) {
		t.Error("the username field starts filled in")
	}
}

// The DNS server choice uses the usual names: automatic (from the ISP)
// or custom servers, with presets and the addresses typed in.
func TestDNSServerChoiceNames(t *testing.T) {
	s := readSrc(t, "src/pages/SysGeneral.svelte")
	for _, want := range []string{"<b>Automatic (from your ISP)</b>", "<b>Custom servers</b>", ">Presets<", "DNS server addresses (one per line)"} {
		if !strings.Contains(s, want) {
			t.Errorf("the DNS servers choice lacks %q", want)
		}
	}
	if strings.Contains(s, "These servers") {
		t.Error(`the DNS servers choice still says "These servers"`)
	}
	if d := readSrc(t, "src/pages/Dashboard.svelte"); !strings.Contains(d, "'Custom servers'") {
		t.Error("the dashboard names custom DNS servers differently")
	}
}

// Administration has the SSH access switch (port, keys only) and an
// admin's own SSH keys; a key's fingerprint is escaped in the address, as it holds + and /.
func TestSSHSettingsAndKeys(t *testing.T) {
	s := readSrc(t, "src/pages/SysAdmin.svelte")
	for _, want := range []string{`label="SSH access"`, "m.ssh!.port", "m.ssh!.keys_only", "SSH keys", "'/auth/ssh-keys'",
		"encodeURIComponent(k.fingerprint)", "fieldErr(errs, 'management.ssh.port')"} {
		if !strings.Contains(s, want) {
			t.Errorf("Administration lacks %s", want)
		}
	}
}

// Administration: Your account (name, the role as a badge and what it
// means, so "admin" never reads "admin · Admin"; password and two-step in
// dialogs) with Credentials & sessions (where this session is from, SSH
// keys) under it, which can grow on its own; Admin access beside them; and
// the accounts with their last sign-in.
func TestAccountCards(t *testing.T) {
	s := readSrc(t, "src/pages/SysAdmin.svelte")
	for _, bad := range []string{"{me?.name} · ", "@{me.ip}", ">Admin</option>"} {
		if strings.Contains(s, bad) {
			t.Errorf("Administration still has %s", bad)
		}
	}
	// The left column holds Your account and, under it, Credentials &
	// sessions, so it is not left half empty beside Admin access.
	order := []string{`<div class="lcol">`, "<h3 class=\"grow\">Your account</h3>", "Can view and change all settings",
		"Change password</button>", "Two-step verification{#if", "<h3>Credentials & sessions</h3>", "Signed in from",
		`<b class="grow">SSH keys</b>`, "<h3>Admin access</h3>", "Management address", "copy(mgmtAddr)",
		"Configuration rollback window (seconds)", "Allowed networks", `label="SSH access"`, "SSH port",
		"Public keys only (no passwords)", "<th>Two-step verification</th><th>Last sign-in</th>",
		`<Modal title="Change password"`, `<Modal title="Two-step verification"`}
	at := -1
	for _, want := range order {
		i := strings.Index(s, want)
		if i < at {
			t.Errorf("%s is missing or out of place", want)
		}
		at = max(at, i)
	}
	if !strings.Contains(s, `<option value="admin">Administrator</option>`) {
		t.Error("the role is not called Administrator")
	}
}

// On a phone: the top bar has room for the logo, the pending-changes bar
// sits right below it, and the bell keeps to the right edge. The dashboard
// command center topology switches to compact mode cleanly on narrow screens.
func TestPhoneDashboardDetails(t *testing.T) {
	top := readSrc(t, "src/components/Topbar.svelte")
	if !strings.Contains(top, `<a class="mbrand" href="#/"><Logo size={30} />`) || !strings.Contains(top, "padding-top: calc(12px + env(safe-area-inset-top))") {
		t.Error("the phone top bar is still cramped")
	}
	// The pending-changes bar sits right under it (57 px tall on a phone).
	if !strings.Contains(top, ".pending { top: calc(57px + env(safe-area-inset-top));") {
		t.Error("the pending-changes bar does not sit right under the phone top bar")
	}
	// With the chips hidden on a phone, the bell keeps to the right edge
	// instead of sliding under the centred logo.
	if !strings.Contains(top, "    .bell { margin-left: auto; }") {
		t.Error("nothing keeps the bell at the right edge on a phone")
	}
	d := readSrc(t, "src/pages/Dashboard.svelte")
	if !strings.Contains(d, "<CommandTopo ") || !strings.Contains(d, "compact={phone}") {
		t.Error("the dashboard does not render the compact command topology on phones")
	}
}

// The logo is blue on light backgrounds and silver on dark ones, chosen by
// the same theme switch as the rest of the page.
func TestLogoFollowsTheme(t *testing.T) {
	l := readSrc(t, "src/components/Logo.svelte")
	for _, want := range []string{`src="/logo-64.png"`, `src="/logo-dark-64.png"`, "/logo-dark-128.png 128w",
		":global(:root[data-theme='dark']) .light { display: none; }", ":global(:root:not([data-theme])) .dark { display: block; }"} {
		if !strings.Contains(l, want) {
			t.Errorf("Logo.svelte lacks %s", want)
		}
	}
	bright := func(name string) float64 {
		f, err := os.Open("public/" + name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		img, err := png.Decode(f)
		if err != nil {
			t.Fatal(err)
		}
		var sum, n float64
		b := img.Bounds()
		for y := b.Min.Y; y < b.Max.Y; y++ {
			for x := b.Min.X; x < b.Max.X; x++ {
				r, g, bl, a := img.At(x, y).RGBA()
				if a > 0xc000 {
					sum += float64(r+g+bl) / 3
					n++
				}
			}
		}
		return sum / n
	}
	for _, size := range []string{"64", "128"} {
		if light, dark := bright("logo-"+size+".png"), bright("logo-dark-"+size+".png"); dark < light*1.2 {
			t.Errorf("the %s px dark-theme logo is not brighter than the light one (%.0f vs %.0f)", size, dark, light)
		}
	}
}

// A healthy router says so plainly, in words that suit a home or a company.
func TestHealthyWording(t *testing.T) {
	h := readSrc(t, "src/lib/health.ts")
	if !strings.Contains(h, "title: 'Network is healthy', sub: 'No issues detected'") || strings.Contains(h, "Everything looks good") {
		t.Error("the healthy summary is not 'Network is healthy / No issues detected'")
	}
}

// The dashboard map counts devices in proper English: 1 Computer,
// 3 Computers, 1 Phone, 6 Other.
func TestDeviceGroupLabels(t *testing.T) {
	got := node(t, `
		const { groupLabel } = await import('./src/lib/devices.ts')
		console.log([[ 'Computers', 1], ['Computers', 3], ['Phones', 1], ['Phones', 0], ['Other', 1], ['Other', 6]].map(([g, n]) => n + ' ' + groupLabel(g, n)).join(', '))`)
	if got != "1 Computer, 3 Computers, 1 Phone, 0 Phones, 1 Other, 6 Other" {
		t.Error(got)
	}
	if !strings.Contains(readSrc(t, "src/components/CommandTopo.svelte"), "l.count === 1 ? 'device' : 'devices'") {
		t.Error("the dashboard map does not use the singular for one device")
	}
}

// Field names and column headings use the usual terms, not words that only
// make sense once you know what they refer to.
func TestNoVagueLabels(t *testing.T) {
	vague := map[string]string{
		">These servers<": "Custom servers", ">Other DNS servers<": "Custom servers",
		">Next router<": "Gateway", ">Through<": "Interface", ">Via<": "WAN",
		">Their ": "Remote ...", "For the other router": "For the remote router",
		">Confirm window": "Rollback window", ">Goes to<": "Forwarded to",
		"<th>Now</th>": "Speed", ">Encrypted DNS now<": "Encrypted DNS status",
	}
	pages, _ := filepath.Glob("src/pages/*.svelte")
	if len(pages) == 0 {
		t.Fatal("no pages")
	}
	for _, p := range pages {
		s := readSrc(t, p)
		for bad, good := range vague {
			if strings.Contains(s, bad) {
				t.Errorf("%s: %q should be %q", filepath.Base(p), strings.Trim(bad, "<>"), good)
			}
		}
	}
}

// The line chips in the top bar never run into what follows them: as many
// as fit are shown, with a "+N" chip for the rest when there is room.
func TestLineChipsFit(t *testing.T) {
	got := node(t, `
		const { chipsThatFit } = await import('./src/lib/chart.ts')
		console.log([chipsThatFit([180, 150, 170], 600), chipsThatFit([180, 150, 170], 520),
			chipsThatFit([180, 150, 170], 400), chipsThatFit([180, 150, 170], 200), chipsThatFit([180], 100),
			chipsThatFit([], 500)].join(','))`)
	// 600: all three (516); 520: all three still fit exactly (180+8+150+8+170=516);
	// 400: two would be 338 + 8 + 48 = 394; 200: one is 180 + 56 = 236 > 200, so none.
	if got != "3,3,2,0,0,0" {
		t.Error(got)
	}
}

// Modals must stay inside the dynamic mobile viewport (never 100vh, which
// extends behind mobile Safari's toolbar) and allow the body to scroll.
func TestModalScrollableOnMobile(t *testing.T) {
	m := readSrc(t, "src/components/Modal.svelte")
	if strings.Contains(m, "100vh") {
		t.Error("Modal.svelte still uses 100vh, which overflows mobile browser bars")
	}
	for _, want := range []string{"max-height: 100%", "min-height: 0", "overflow-y: auto", "overscroll-behavior: contain", "visualViewport", "safe-area-inset-bottom"} {
		if !strings.Contains(m, want) {
			t.Errorf("Modal.svelte lacks %q", want)
		}
	}
}

// The Events page shows active health alerts (including which service failed)
// and lets admins clear failed service alerts without rebooting.
func TestEventsShowsActiveAlerts(t *testing.T) {
	e := readSrc(t, "src/pages/Events.svelte")
	for _, want := range []string{"problems(app.status?.health)", "Active alerts", "/v1/system/reset-failed", "Clear alert"} {
		if !strings.Contains(e, want) {
			t.Errorf("Events.svelte lacks %q", want)
		}
	}
	if strings.Contains(e, "\n  .t {") {
		t.Error("Events.svelte defines .t which collides with <table class=\"t\">")
	}
}

// Regression guards for mobile usability, theme controls, and encrypted backups.
func TestUIPolishRegressions(t *testing.T) {
	if css := readSrc(t, "src/app.css"); !strings.Contains(css, "@media (pointer: coarse)") || !strings.Contains(css, "font-size: 16px") {
		t.Error("app.css must keep touch inputs at 16px to prevent iOS Safari auto-zoom")
	}
	if top := readSrc(t, "src/components/Topbar.svelte"); !strings.Contains(top, ".menu > button") {
		t.Error("Topbar.svelte must scope .menu > button so .appear radio buttons are not clobbered")
	}
	if dev := readSrc(t, "src/pages/Devices.svelte"); !strings.Contains(dev, `<th class="mac">MAC address</th>`) {
		t.Error("Devices.svelte MAC header must carry class=\"mac\" to match hidden td.mac at <=900px")
	}
	if mock := readSrc(t, "src/lib/mock.ts"); strings.Contains(mock, "rnbackup") {
		t.Error("mock.ts still exports legacy .rnbackup extension instead of .gnbackup")
	}
	if gen := readSrc(t, "src/pages/SysGeneral.svelte"); !strings.Contains(gen, "disabled={readOnly()}") || !strings.Contains(readSrc(t, "src/components/TimeZoneSelect.svelte"), "disabled = false") {
		t.Error("TimeZoneSelect must honor readOnly()")
	}
	if rules := readSrc(t, "src/pages/Rules.svelte"); !strings.Contains(rules, "/v1/firewall/stats") || !strings.Contains(rules, "Reset counters") {
		t.Error("Rules.svelte must display live firewall rule hit counters and reset action")
	}
	if log := readSrc(t, "src/pages/FirewallLog.svelte"); !strings.Contains(log, "Block IP") || !strings.Contains(log, "/v1/firewall/log/clear") {
		t.Error("FirewallLog.svelte must support live filtering, Block IP, and clearing view")
	}
	if ev := readSrc(t, "src/pages/Events.svelte"); !strings.Contains(ev, "/v1/events/clear") || !strings.Contains(ev, "Cannot be edited") || !strings.Contains(ev, "{#if unsaved}") {
		t.Error("Events.svelte must support clearing live events, mark the audit log as not editable and say when it cannot be saved")
	}
}

// Frosted glass works in every browser. The CSS minifier (lightningcss)
// writes the -webkit- copy Safari needs by itself, but where the source has
// both, standard first, it keeps only the -webkit- one, which Chrome, Edge
// and Firefox ignore: they drew no blur. So the source has the standard
// property only, and the built CSS has both.
func TestBackdropFilterInEveryBrowser(t *testing.T) {
	found := 0
	err := filepath.WalkDir("src", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasSuffix(path, ".svelte") || strings.HasSuffix(path, ".css")) {
			return err
		}
		src := read(t, path)
		found += strings.Count(src, "backdrop-filter:")
		if strings.Contains(src, "-webkit-backdrop-filter") {
			t.Errorf("%s writes -webkit-backdrop-filter; write backdrop-filter only", path)
		}
		return nil
	})
	if err != nil || found < 5 {
		t.Fatalf("%v; %d backdrop filters found", err, found)
	}
	css, _ := filepath.Glob("dist/assets/*.css")
	for _, f := range css {
		built := read(t, f)
		std := regexp.MustCompile(`(^|[;{])backdrop-filter:`).FindAllString(built, -1)
		if pre := strings.Count(built, "-webkit-backdrop-filter:"); len(std) < pre {
			t.Errorf("%s: %d -webkit-backdrop-filter but only %d backdrop-filter", f, pre, len(std))
		}
	}
}

// The page background's drawn layer has the side menu's glow in it, so it is
// drawn again when the menu comes and goes: signing in left the menu without
// it until the window was resized, and signing out left its strip across the
// sign-in page. The banner is not repainted at every step of a resize.
func TestDrawnLightFollowsThePage(t *testing.T) {
	o := readSrc(t, "src/lib/optical.ts")
	if !strings.Contains(o, "if (document.querySelector('aside') !== drawnMenu) schedule()") {
		t.Error("the background is not drawn again when the side menu comes or goes")
	}
	if !strings.Contains(o, "settle = window.setTimeout(paintBanner, painted ? 140 : 0)") {
		t.Error("the banner is repainted while its size is still changing")
	}
	if !strings.Contains(readSrc(t, "src/main.ts"), "initOptical()") {
		t.Error("the drawn light is never started")
	}
}

// The painted banner covers every pixel and keeps the words on it readable:
// 4.5:1 for the page's text colour where they start.
func TestBannerPaint(t *testing.T) {
	got := node(t, `
		import { readFileSync } from 'node:fs'
		import { registerHooks } from 'node:module'
		registerHooks({ resolve: (s, c, next) => next(s === './noise' ? './noise.ts' : s, c) })
		globalThis.document = { documentElement: {}, createElement: () => ({}) }
		globalThis.matchMedia = () => ({})
		const { bannerPixels } = await import('./src/lib/optical.ts')
		const lum = ([r, g, b]) => [r, g, b].map(v => (v /= 255) <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4).reduce((a, v, i) => a + v * [.2126, .7152, .0722][i], 0)
		const w = 1128, h = 94, px = bannerPixels(w, h, w, h, 16), at = (x, y) => px.subarray((x + y * w) * 4, (x + y * w) * 4 + 4)
		const page = [4, 101, 134] // the brightest spot of the background
		let worst = 99
		for (let y = 50; y < 74; y++) for (let x = 88; x < 200; x++) {
			const [r, g, b, a] = at(x, y), k = a / 255
			worst = Math.min(worst, (lum([241, 246, 255]) + .05) / (lum([r, g, b].map((v, i) => v * k + page[i] * (1 - k))) + .05))
		}
		console.log(px.length === w * h * 4, at(w >> 1, h >> 1)[3] > 150, worst >= 4.5 ? 'readable' : worst.toFixed(2))`)
	if got != "true true readable" {
		t.Error(got)
	}
}

// Menus and search results lie over the page and must hide it: as glass
// cards they let the dashboard's text show through their own.
func TestFloatingMenusAreSolid(t *testing.T) {
	app := readSrc(t, "src/app.css")
	if !strings.Contains(app, ".menu.card, .hits.card, .drop.card { --card-fill: var(--float-fill); }") {
		t.Error("menus and search results do not use the solid fill")
	}
	fills := regexp.MustCompile(`--float-fill: ([^;]+);`).FindAllStringSubmatch(app, -1)
	if len(fills) != 3 {
		t.Errorf("%d solid fills, want one for the light theme and two for the dark (chosen, and by system)", len(fills))
	}
	for _, f := range fills {
		if strings.Contains(f[1], "rgba") || strings.Contains(f[1], "transparent") {
			t.Errorf("the solid fill %s lets the page through", f[1])
		}
	}
	for _, m := range regexp.MustCompile(`main \.card:not\(([^)]*)\)`).FindAllStringSubmatch(readSrc(t, "src/glass.css"), -1) {
		if strings.Contains(m[1], ".menu") && !(strings.Contains(m[1], ".hits") && strings.Contains(m[1], ".drop")) {
			t.Errorf("glass.css turns search results or drop-down menus into glass: :not(%s)", m[1])
		}
	}
}

// A rule in the shared stylesheets for a dark background must outrank the
// component's own ":root[data-theme='dark'] .x.svelte-hash"; written as
// html[...][...] .x it lost without a word and never applied.
func TestDarkGlowsOutrankTheComponents(t *testing.T) {
	css := readSrc(t, "src/refinement.css")
	for _, sel := range []string{"aside::before", "aside::after", ".cmd-topo", ".cmd-card", ".wrap::before", "main .hero-banner:not(.warn):not(.bad)"} {
		if !strings.Contains(css, `html:root[data-smooth][data-glass="on"][data-theme="dark"] `+sel+"{") {
			t.Errorf("refinement.css: the rule for %s is outranked by the component's own", sel)
		}
	}
	// "not (a feature the browser does not know)" is false: Safari and
	// Firefox would drop the block.
	for _, f := range []string{"src/app.css", "src/glass.css", "src/refinement.css", "src/optical.css"} {
		if regexp.MustCompile(`@media[^{]*not \(prefers-reduced-transparency`).MatchString(readSrc(t, f)) {
			t.Errorf("%s: a rule under \"not (prefers-reduced-transparency)\" is lost where the feature is unknown", f)
		}
	}
}

// One lost request is asked again before a page says that something is
// unavailable; an answer, an error included, is final. Signing out is no
// outage either.
func TestOneLostRequestIsNoOutage(t *testing.T) {
	got := node(t, `
		const { patient } = await import('./src/lib/retry.ts')
		const run = async (...answers) => {
			let n = 0
			const ask = async () => { const a = answers[n++]; if (typeof a === 'number') throw Object.assign(new Error('x'), { status: a }); return a }
			const r = await patient(ask, 1).catch(e => 'failed ' + e.status)
			return r + ' after ' + n
		}
		console.log([await run('ok'), await run(0, 'ok'), await run(0, 0, 'ok'), await run(500, 'ok'), await run(401, 'ok')].join(', '))`)
	if got != "ok after 1, ok after 2, failed 0 after 2, failed 500 after 1, failed 401 after 1" {
		t.Error(got)
	}
	store := readSrc(t, "src/lib/store.svelte.ts")
	if !strings.Contains(store, "await poll<Status>('/v1/status')") || !strings.Contains(store, "app.statusFailed = app.auth.authenticated") {
		t.Error("the status poll reports an outage after one lost request, or after signing out")
	}
}

// While the status cannot be read, no card shows the last rates as current,
// and the map keeps the last known devices rather than counting none.
func TestDashboardWithoutStatus(t *testing.T) {
	d := readSrc(t, "src/pages/Dashboard.svelte")
	if strings.Contains(d, "devicesFailed ? [] : devices") {
		t.Error("the map shows 0 devices when the device list cannot be read")
	}
	card := d[strings.Index(d, `<section class="card traffic"`):]
	card = card[:strings.Index(card, "</section>")]
	for _, m := range regexp.MustCompile(`\{(?:bps|splitRate)\(now\.[rt]x\)`).FindAllString(card, -1) {
		t.Errorf("the traffic card shows %s} while the status is unavailable", m)
	}
}

// Glass or Classic can be chosen on a phone too, where the drawer stands in
// for the account menu.
func TestSurfaceChoiceOnPhones(t *testing.T) {
	for _, f := range []string{"src/components/Sidebar.svelte", "src/components/Topbar.svelte"} {
		if s := readSrc(t, f); !strings.Contains(s, `aria-label="Surface"`) || !strings.Contains(s, "setGlass(glass)") {
			t.Errorf("%s lacks the choice between Glass and Classic", f)
		}
	}
}

// A phone held upright shows the same five states in the banner as one held
// sideways, small enough for one row, and the map's card has its icon like
// every card below it.
func TestPhoneBannerAndMapHeader(t *testing.T) {
	d := readSrc(t, "src/pages/Dashboard.svelte")
	if strings.Contains(d, ".hb-chips {display:none}") {
		t.Error("the banner hides its states on an upright phone")
	}
	narrow := d[strings.Index(d, "  @media (max-width: 640px) {\n    .hero-banner"):]
	narrow = narrow[:strings.Index(narrow, "\n  }\n")]
	if !strings.Contains(narrow, ".hb-chips { width: 100%; display: grid; grid-template-columns: repeat(5, minmax(0, 1fr));") {
		t.Error("the five states do not share one row on an upright phone")
	}
	chips := d[strings.Index(d, `<div class="hb-chips">`):]
	chips = chips[:strings.Index(chips, "</section>")]
	if n, icons := strings.Count(chips, `class="chip`), strings.Count(chips, "<SectionIcon "); n != 5 || icons != n {
		t.Errorf("%d states with %d icons, want 5 with one each", n, icons)
	}
	head := d[strings.Index(d, `<section class="card phone-map">`):]
	head = head[:strings.Index(head, "</div>")]
	if !strings.Contains(head, `<span class="hic"><SectionIcon name="lan" /></span>`) {
		t.Error("the map's card has no icon on a phone")
	}
	// Dark wells would cut holes in the banner's light: they are for a wide one.
	if !strings.Contains(d, "@media (min-width: 641px) { :global(:root[data-theme='dark']) .chip { background: rgba(17, 39, 80") {
		t.Error("the states are dark wells on an upright phone")
	}
	// The banner is lifted over what follows; its shadow must not fall on it.
	if !strings.Contains(readSrc(t, "src/glass.css"), "main .hero-banner:not(.warn,.bad) ~ * {position:relative}") {
		t.Error("the banner's shadow dims the heading of the card below it")
	}
	if !strings.Contains(d, ".phone-map + .cmd-card {margin-bottom:12px}") {
		t.Error("the opened map touches the card below it")
	}
	got := node(t, `
		const { durationShort } = await import('./src/lib/format.ts')
		console.log([42, 90, 3661, 51720, 225120, 9 * 86400, 400 * 86400].map(durationShort).join(', '))`)
	if got != "42s, 1m, 1h 1m, 14h 22m, 2d 14h, 9d 0h, 400d" {
		t.Error(got)
	}
}

// The number of firewall rules is said in the banner and in Core Services;
// the figures under the map count what is opened to the internet instead.
func TestMapFiguresDoNotRepeatTheBanner(t *testing.T) {
	d := readSrc(t, "src/pages/Dashboard.svelte")
	rail := d[strings.Index(d, `<div class="kpi-rail">`):]
	rail = rail[:strings.Index(rail, "</section>")]
	if strings.Contains(rail, "s.firewall.rules") {
		t.Error("the figures under the map repeat the banner's rule count")
	}
	if !strings.Contains(rail, `href="#/firewall/forward"`) || !strings.Contains(rail, "{s.firewall.port_forwards}") {
		t.Error("the figures under the map lack the port forwards")
	}
}

// The interface says what can be checked, once, and in one set of words: no
// speed it cannot measure, no praise for a list, on and off for what is on
// and off.
func TestPlainWording(t *testing.T) {
	files, _ := filepath.Glob("src/*/*.svelte")
	boast := regexp.MustCompile(`(?i)zero-latency|few false positives|blazing|seamless|effortless|ultra-fast|world-class`)
	for _, f := range files {
		if m := boast.FindString(readSrc(t, f)); m != "" {
			t.Errorf("%s says %q, which nothing on the page can show", f, m)
		}
	}
	d := readSrc(t, "src/pages/Dashboard.svelte")
	for _, state := range []string{"DNSSEC", "Threat feeds", "DNS filtering"} {
		if !strings.Contains(d, "'"+state+" on' : '"+state+" off'") {
			t.Errorf("Protection Settings does not say %s on or off", state)
		}
	}
	metrics := d[strings.Index(d, `<div class="net-metrics">`):]
	metrics = metrics[:strings.Index(metrics, "{/if}")]
	if strings.Contains(metrics, "WAN links up") {
		t.Error("the line's quality repeats the number of WAN links")
	}
}

// Every page that uses data licensed for personal use only says so where
// it is used, with where to get a business license.
func TestLicenseNotesWhereDataIsUsed(t *testing.T) {
	for page, data := range map[string]string{
		"src/pages/Countries.svelte":   "Country lists by IPNova, made alongside GateNova from the registries' own data and signed. Free for personal use",
		"src/pages/FirewallLog.svelte": "Lists by IPNova, made alongside GateNova, free for personal use",
		"src/pages/Dns.svelte":         "Lists by ShieldNova, made alongside GateNova to block precisely rather than broadly. Free for personal use",
	} {
		s := readSrc(t, page)
		if !strings.Contains(s, data) || !strings.Contains(s, `href="https://novaod.com/licensing"`) {
			t.Errorf("%s does not say whose data it uses and where to license it", page)
		}
	}
}

// With nothing let in from the internet, the country page says that new
// connections from outside are blocked anyway, and claims nothing about
// what its counts would have been.
func TestCountryPageSaysWhatIsBlockedAnyway(t *testing.T) {
	s := readSrc(t, "src/pages/Countries.svelte")
	for _, want := range []string{
		"status?.inbound?.length === 0",
		"With the current settings nothing is open to the internet, so new connections from outside are blocked with or without country blocking.",
		"Some sites and apps may stop working.",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("Countries.svelte lacks %q", want)
		}
	}
}

// The DNS page recommends no other blocklist: custom lists are the user's
// own choice.
func TestNoOtherBlocklistRecommended(t *testing.T) {
	if s := readSrc(t, "src/pages/Dns.svelte"); strings.Contains(strings.ToLower(s), "hagezi") {
		t.Error("Dns.svelte still recommends HaGeZi's lists")
	}
}

// An offline device has a Wake button in the list, and every device one
// in its dialog; the demo answers it.
func TestDevicesCanWake(t *testing.T) {
	s := readSrc(t, "src/pages/Devices.svelte")
	for _, want := range []string{"post('/v1/devices/wake', { mac: d.mac, lan: d.lan })", "{#if !d.online}", "Wake-up sent to ", "Works when Wake-on-LAN is on in the device."} {
		if !strings.Contains(s, want) {
			t.Errorf("Devices.svelte lacks %q", want)
		}
	}
	if !strings.Contains(readSrc(t, "src/lib/mock.ts"), "case 'POST /v1/devices/wake':") {
		t.Error("the demo does not answer /v1/devices/wake")
	}
}

// The glass edge (light along the rim, a thicker pane) is drawn without
// blurring anything, and goes with the rest of the glass when the system
// asks for less transparency or more contrast.
func TestGlassEdge(t *testing.T) {
	g := readSrc(t, "src/glass.css")
	for _, want := range []string{
		"background:conic-gradient(var(--spec-2) 0deg",
		"mask:linear-gradient(#000 0 0) content-box exclude,linear-gradient(#000 0 0);",
		`html[data-glass="on"] main .card::after {display:none}`,
		`html[data-glass="on"][data-theme] main .card:is(.cmd-card,.phone-map) {background:var(--card);box-shadow:none;border-color:var(--border)}`,
	} {
		if !strings.Contains(g, want) {
			t.Errorf("glass.css lacks %q", want)
		}
	}
	edge := g[strings.Index(g, "&::after {"):]
	if edge = edge[:strings.Index(edge, "}")]; strings.Contains(edge, "backdrop-filter") || strings.Contains(edge, "filter:") {
		t.Errorf("the glass edge blurs: %s", edge)
	}
}

// The glass is equally thick on all four sides, the drawn banner included:
// a line inside the top alone left the sides and the bottom looking thin.
func TestGlassEdgeAllRound(t *testing.T) {
	g := readSrc(t, "src/glass.css")
	if !strings.Contains(g, "box-shadow: inset 0 0 0 1px var(--gleam-ring), inset 0 1px 0 var(--gleam),") {
		t.Error("the line of light inside the edge does not go all the way round")
	}
	if n := strings.Count(g, "--gleam-ring:"); n != 2 {
		t.Errorf("--gleam-ring set %d times, want 2 (light, dark)", n)
	}
	if !strings.Contains(readSrc(t, "src/refinement.css"), "main .card:is(.cmd-card,.phone-map){border-color:transparent;box-shadow:inset 0 0 0 1px ") {
		t.Error("the map's edge is thinner at the sides")
	}
	if !strings.Contains(readSrc(t, "src/lib/optical.ts"), "edgeDistance(x, y, 2, 2, cw - 2, ch - 2, radius - 2)") {
		t.Error("the drawn banner's edge is thinner at the sides")
	}
}

// The glow of the phone map runs down to the card's edge and is gone before
// the other three. Cut off short of it, it left a dark bar along the bottom.
func TestPhoneMapGlow(t *testing.T) {
	d := readSrc(t, "src/pages/Dashboard.svelte")
	m := regexp.MustCompile(`\.phone-map \{padding:0 10px (\d+)px;`).FindStringSubmatch(d)
	if m == nil {
		t.Fatal("no padding on .phone-map")
	}
	s := readSrc(t, "src/components/NetworkPulse.svelte")
	if !strings.Contains(s, "margin-bottom:-"+m[1]+"px;") {
		t.Errorf("the glow ends %spx above the card's edge", m[1])
	}
	if !strings.Contains(s, `<div class="sky"><div class="horizon"></div></div>`) || strings.Contains(s, "isolation:isolate;overflow:hidden") {
		t.Error("the logo's glow is cut off at the top of the picture")
	}
	// Farthest corner: the ellipse reaches the top and the sides at 1/√2 of its size.
	if !strings.Contains(s, "radial-gradient(ellipse at 50% 115%,var(--accent-soft),transparent 70%)") {
		t.Error("the glow is still there at the top and the sides, where it is cut off")
	}
}

// The label of a primary button is readable all along its gradient: 4.5:1 in
// the dark theme and, for people who ask for more contrast, in the light one,
// whose button is otherwise a brighter blue, at 3.5:1 or better. The gradient
// starts at the button's edge:
// begun inside the clear border, it repeats there as a line of its far end.
func TestPrimaryButton(t *testing.T) {
	css := readSrc(t, "src/app.css")
	lum := func(hex string) float64 {
		n, err := strconv.ParseUint(hex, 16, 32)
		if err != nil {
			t.Fatal(err)
		}
		c := func(v uint64) float64 {
			x := float64(v&255) / 255
			if x <= .04045 {
				return x / 12.92
			}
			return math.Pow((x+.055)/1.055, 2.4)
		}
		return .2126*c(n>>16) + .7152*c(n>>8) + .0722*c(n)
	}
	hex := regexp.MustCompile(`#([0-9a-f]{6})`)
	grads := regexp.MustCompile(`--accent-grad: [^;]*;`).FindAllString(css, -1)
	labels := regexp.MustCompile(`--on-accent: #([0-9a-f]{6});`).FindAllStringSubmatch(css, -1)
	if len(grads) != 4 || len(labels) != 3 {
		t.Fatalf("%d gradients and %d label colours, want 4 (light, dark, system dark, more contrast) and 3", len(grads), len(labels))
	}
	labels = append(labels, labels[0]) // more contrast: the light theme
	for i, g := range grads {
		least := 4.5
		if i == 0 {
			least = 3.5
		}
		for _, stop := range hex.FindAllStringSubmatch(g, -1) {
			a, b := lum(labels[i][1]), lum(stop[1])
			if r := (max(a, b) + .05) / (min(a, b) + .05); r < least {
				t.Errorf("label #%s on #%s: %.2f:1, want %.1f:1", labels[i][1], stop[1], r, least)
			}
		}
	}
	if n := strings.Count(css, "background: var(--accent-grad) border-box;"); n != 2 {
		t.Errorf("%d of the 2 primary button fills start at its edge", n)
	}
}

// The state dots are told apart by colour alone at 8px: no halo as large as
// the dot, and no green and blue that both lean to cyan.
func TestStateDots(t *testing.T) {
	css := readSrc(t, "src/app.css")
	if !strings.Contains(css, ":root[data-theme='dark'] .dot { --halo: 0 0 4px -1px; }") {
		t.Error("the halo of a dot is as large as the dot")
	}
	if regexp.MustCompile(`\[data-theme='dark'\] \.dot\.(green|blue) \{[^}]*var\(--(green|accent)\)`).MatchString(css) {
		t.Error("the green and the blue dot are the theme's, a few degrees of hue apart")
	}
}

// The dark theme's light is drawn three ways: by CSS, by the GPU and, for the
// banner, by the CPU. Each has the colours for itself, so a change to one
// must reach the others, and the dark theme chosen by the system must be the
// one chosen by hand.
func TestPaletteInStep(t *testing.T) {
	glass, ref, opt, app := readSrc(t, "src/glass.css"), readSrc(t, "src/refinement.css"), readSrc(t, "src/lib/optical.ts"), readSrc(t, "src/app.css")
	vec := func(hex string) string {
		n, err := strconv.ParseUint(hex, 16, 32)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("vec3(%d., %d., %d.)", n>>16, n>>8&255, n&255)
	}
	dark := glass[strings.Index(glass, `html[data-glass="on"][data-theme="dark"] {`):]
	wash := regexp.MustCompile(`(?s)--wash: (.*?);`).FindStringSubmatch(dark)
	page := ref[strings.Index(ref, "body::before{"):]
	page = page[:strings.Index(page, "}")]
	colours := regexp.MustCompile(`#([0-9a-f]{6})`).FindAllStringSubmatch(wash[1], -1)
	if len(colours) != 4 {
		t.Fatalf("%d colours in the dark page, want three glows and a ground", len(colours))
	}
	for i, c := range colours {
		if !strings.Contains(page, "#"+c[1]) {
			t.Errorf("refinement.css draws the page without #%s", c[1])
		}
		drawn := "a = mix(a, " + vec(c[1]) + ", glow("
		if i >= 2 { // the ground and the glow at its foot are mixed first
			drawn = "vec3 a = mix(" + vec(colours[3][1]) + ", " + vec(colours[2][1]) + ", glow("
		}
		if !strings.Contains(opt, drawn) {
			t.Errorf("the GPU draws the page without #%s: no %s", c[1], drawn)
		}
	}
	side := regexp.MustCompile(`linear-gradient\(175deg,#([0-9a-f]{6})f5,#([0-9a-f]{6})f5\)`).FindStringSubmatch(glass)
	if side == nil || !strings.Contains(opt, "mix("+vec(side[1])+", "+vec(side[2])+", tt)") {
		t.Errorf("the side menu's fill differs between glass.css and the GPU: %v", side)
	}
	ink, err := strconv.ParseFloat(regexp.MustCompile(`const INK = (\.\d+)`).FindStringSubmatch(opt)[1], 64)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("linear-gradient(#061632%02[1]x,#061632%02[1]x)", int(math.Round(ink*255))); !strings.Contains(ref, want) {
		t.Errorf("the banner's night blue in refinement.css is not %s, as the drawn one", want)
	}
	block := func(start string) string {
		b := app[strings.Index(app, start)+len(start):]
		return strings.Join(strings.Fields(b[:strings.Index(b, "}")]), " ")
	}
	if block(":root[data-theme='dark'] {") != block(":root:not([data-theme]) {") {
		t.Error("app.css: the dark theme chosen by the system differs from the one chosen by hand")
	}
	bar := regexp.MustCompile(`content="(#[0-9a-f]{6})" media="\(prefers-color-scheme: (light|dark)\)"`)
	for _, m := range bar.FindAllStringSubmatch(readSrc(t, "index.html"), -1) {
		if !strings.Contains(readSrc(t, "src/lib/theme.svelte.ts"), "'"+m[1]+"'") {
			t.Errorf("the browser's bar is %s in index.html (%s) and another colour in theme.svelte.ts", m[1], m[2])
		}
	}
}

// The lit horizon behind the large map fades out before the map's edges: cut
// off there, it ended in a hard line at the bottom and at both sides.
func TestMapHorizonFades(t *testing.T) {
	s := readSrc(t, "src/components/CommandTopo.svelte")
	if !strings.Contains(s, `<div class="sky" aria-hidden="true"><div class="horizon"></div></div>`) ||
		!strings.Contains(s, "mask: linear-gradient(90deg, transparent, #000 17%, #000 83%, transparent) intersect, linear-gradient(#000 60%, transparent 98%);") {
		t.Error("the horizon is cut off at the map's edges")
	}
}
