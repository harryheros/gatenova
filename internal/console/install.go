package console

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

type blockDev struct {
	Name       string     `json:"name"`
	Size       int64      `json:"size"`
	Model      string     `json:"model"`
	Tran       string     `json:"tran"`
	Type       string     `json:"type"`
	PKName     string     `json:"pkname"`
	PartType   string     `json:"parttype"`
	RO         bool       `json:"ro"`
	Mountpoint string     `json:"mountpoint"`
	Children   []blockDev `json:"children"`
}

const espType = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"

// SlotSize is the size of each system slot, and ESPSize of the boot
// partition, in systemd-repart's notation. The image's partition
// definitions use the same sizes (image/image_test.go).
const (
	SlotSize = "1536M"
	ESPSize  = "512M"
	// MinDisk is the smallest target disk: 8 GB as disks are sold (an
	// "8 GB" USB stick holds 8,000,000,000 bytes or a little more).
	MinDisk = 8_000_000_000
)

// gib states a disk size in GiB (1024³ bytes), the unit Proxmox, VMware,
// Hyper-V and lsblk use and the partition layout is given in: a 12 GiB
// virtual disk shows as 12.0 GiB, not as 12.9 decimal GB.
func gib(b int64) string {
	return fmt.Sprintf("%.1f GiB", float64(b)/(1<<30))
}

// Media is where the installation disc is mounted when GateNova runs
// from it (image/iso/mkiso.sh): the system partition as a file and the
// boot partition's files.
const Media = "/run/gn-media/gatenova"

// source is what an installation copies: from the disk GateNova runs on
// (a USB stick), the boot partition and the active slot block for block;
// from the installation disc, the boot partition's files and the system
// file.
type source struct {
	disk   string // the drive the system runs from, never offered as a target
	esp    string // boot partition to copy, or
	espDir string // the files to put on a new one
	root   string // system file, or "" for the running slot ("auto")
	from   string // for messages
}

func cmdlineHas(flag string) bool {
	b, _ := os.ReadFile("/proc/cmdline")
	return slices.Contains(strings.Fields(string(b)), flag)
}

// Live reports whether GateNova runs from the installation disc.
func Live() bool { return cmdlineHas("gatenova.live") }

// InstallerMode reports whether the system booted the ISO's guided installer entry.
func InstallerMode() bool { return cmdlineHas("gatenova.installer") }

func findSource(devs []blockDev) (source, error) {
	if Live() {
		if _, err := os.Stat(Media + "/root.erofs"); err != nil {
			return source{}, fmt.Errorf("installation media is not mounted at %s", Media)
		}
		return source{
			disk:   mountDisk("/run/gn-media"),
			espDir: Media + "/esp",
			root:   Media + "/root.erofs",
			from:   "the installation media",
		}, nil
	}
	src := source{disk: rootDisk()}
	src.from = "/dev/" + src.disk
	for _, d := range devs {
		if d.Name != src.disk {
			continue
		}
		for _, p := range d.Children {
			if strings.EqualFold(p.PartType, espType) {
				src.esp = "/dev/" + p.Name
			}
		}
	}
	if src.esp == "" {
		return src, fmt.Errorf("cannot find the boot partition of /dev/%s", src.disk)
	}
	return src, nil
}

func listDisks() ([]blockDev, error) {
	out, err := exec.Command("lsblk", "-J", "-b", "-o", "NAME,SIZE,MODEL,TRAN,TYPE,PKNAME,PARTTYPE,RO,MOUNTPOINT").Output()
	if err != nil {
		return nil, fmt.Errorf("lsblk: %w", err)
	}
	var lb struct {
		Blockdevices []blockDev `json:"blockdevices"`
	}
	if err := json.Unmarshal(out, &lb); err != nil {
		return nil, err
	}
	return lb.Blockdevices, nil
}

func hasMounted(d blockDev) bool {
	if d.Mountpoint != "" {
		return true
	}
	for _, c := range d.Children {
		if hasMounted(c) {
			return true
		}
	}
	return false
}

// targets are the disks GateNova can be installed on: whole writable disks
// of MinDisk or more, not the active boot drive, not mounted, and not CD/loop/zram.
func targets(devs []blockDev, src source) []blockDev {
	var out []blockDev
	for _, d := range devs {
		if d.Type == "disk" && !d.RO && !hasMounted(d) && d.Name != src.disk && d.Size >= MinDisk && !strings.HasPrefix(d.Name, "zram") {
			out = append(out, d)
		}
	}
	return out
}

func installerBanner(version string) string {
	if version == "" || version == "unknown" {
		return "GateNova Installer"
	}
	return "GateNova " + version + " Installer"
}

func installerStepBanner(version, step string) string {
	base := installerBanner(version)
	if step == "" {
		return base
	}
	return base + " | " + step
}

// runInstaller presents the dedicated guided installer when booted from the
// ISO's default entry. It returns true if the user chooses to continue into
// the live router console.
func runInstaller(version string) bool {
	defer leaveInstaller()
	banner := installerBanner(version)
	welcomeBanner := installerStepBanner(version, "1 / 5  Welcome")
	for {
		switch chooseDialog(welcomeBanner, "Welcome", installerWelcomeLines(), installerWelcomeItems(), "↑↓ Move   Enter Select   1-5 Shortcut") {
		case chooseEOF:
			return false
		case 0:
			if err := Install(); err != nil {
				screenDialog(banner, "Installation failed", formatErrLinesDialog(err))
			}
		case 1:
			return true
		case 2:
			runShell()
		case 3:
			if chooseDialogButtons(banner, "Reboot", []string{"Reboot the machine now?"}, []button{{Label: "No"}, {Label: "Yes", Danger: true}}, 0, "←→ Switch   Enter Confirm   Esc Cancel") == 1 {
				if err := exec.Command("systemctl", "reboot").Run(); err != nil {
					screenDialog(banner, "Reboot", []string{dlgRed("Reboot failed:") + " " + err.Error()})
				}
			}
		case 4:
			if chooseDialogButtons(banner, "Power off", []string{"Power off the machine now?"}, []button{{Label: "No"}, {Label: "Yes", Danger: true}}, 0, "←→ Switch   Enter Confirm   Esc Cancel") == 1 {
				if err := exec.Command("systemctl", "poweroff").Run(); err != nil {
					screenDialog(banner, "Power off", []string{dlgRed("Power off failed:") + " " + err.Error()})
				}
			}
		}
	}
}

// installerWelcomeItems is the welcome menu; each item says what it does,
// so the screen above it needs no introduction.
func installerWelcomeItems() []item {
	return []item{
		{Label: "Install", Detail: "Install GateNova on an internal disk"},
		{Label: "Live", Detail: "Run without installing; nothing is saved"},
		{Label: "Shell", Detail: "Root shell for troubleshooting"},
		{Label: "Reboot", Detail: "Restart the machine"},
		{Label: "Power off", Detail: "Shut down the machine"},
	}
}

func installerWelcomeLines() []string {
	if hw := hardwareSummary(); hw != "" {
		return []string{dlgMuted("System: " + hw)}
	}
	return nil
}

func hardwareSummary() string {
	var parts []string
	if n := runtime.NumCPU(); n > 0 {
		parts = append(parts, fmt.Sprintf("%d CPU", n))
	}
	if mem := totalMem(); mem != "" {
		parts = append(parts, mem+" RAM")
	}
	if nics := countPhysicalNICs(); nics > 0 {
		label := "NICs"
		if nics == 1 {
			label = "NIC"
		}
		parts = append(parts, fmt.Sprintf("%d %s", nics, label))
	}
	if devs, err := listDisks(); err == nil {
		if src, err := findSource(devs); err == nil {
			n := len(targets(devs, src))
			label := "disks"
			if n == 1 {
				label = "disk"
			}
			parts = append(parts, fmt.Sprintf("%d target %s", n, label))
		}
	}
	return strings.Join(parts, " · ")
}

// totalMem is the memory the kernel reports, in GiB as hypervisors count
// it (a 2048 MB VM shows about 1.9 GiB: the kernel keeps some).
func totalMem() string {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fs := strings.Fields(line)
			if len(fs) >= 2 {
				if kb, err := strconv.ParseFloat(fs[1], 64); err == nil && kb > 0 {
					return fmt.Sprintf("%.1f GiB", kb/(1024*1024))
				}
			}
		}
	}
	return ""
}

func countPhysicalNICs() int {
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if e.Name() == "lo" {
			continue
		}
		if _, err := os.Stat(filepath.Join("/sys/class/net", e.Name(), "device")); err == nil {
			n++
		}
	}
	return n
}

func formatErrLinesDialog(err error) []string {
	raw := strings.Split(strings.TrimSpace(err.Error()), "\n")
	lines := []string{dlgRed("The installation did not complete."), ""}
	for _, l := range raw {
		l = strings.TrimSpace(l)
		if l != "" {
			lines = append(lines, trunc(l, dlgWidth-6))
		}
	}
	return lines
}

// Install asks for a disk and installs GateNova on it, from the drive it
// runs from or from the installation disc. The boot partition and the
// first system slot are written; an empty second slot is created for
// updates; the settings partition is made on first boot of the installed
// system.
func Install() error {
	ver := imageVersion()
	banner := installerBanner(ver)
	for {
		devs, err := listDisks()
		if err != nil {
			return err
		}
		src, err := findSource(devs)
		if err != nil {
			return err
		}
		disks := targets(devs, src)
		if len(disks) == 0 {
			lines := []string{
				dlgRed("No disk to install on."),
				"",
				"GateNova needs an unmounted disk of 8 GB (7.45 GiB) or more.",
			}
			if src.disk != "" {
				lines = append(lines, dlgMuted("/dev/"+src.disk+" holds this installer and is not offered."))
			}
			lines = append(lines, dlgMuted("In a virtual machine, add a disk of 8 GiB or more."))
			screenDialog(banner, "Choose a disk", lines)
			return nil
		}
		var items []item
		for _, d := range disks {
			model := trunc(strings.TrimSpace(d.Model), 16)
			if model == "" {
				model = "Disk"
			}
			bus := strings.ToUpper(strings.TrimSpace(d.Tran))
			detail := fmt.Sprintf("%9s  %-16s %s", gib(d.Size), model, bus)
			if len(d.Children) > 0 {
				detail = strings.TrimSpace(detail) + " *"
			}
			items = append(items, item{Label: "/dev/" + d.Name, Detail: strings.TrimSpace(detail)})
		}
		note := dlgMuted("* has partitions now")
		if src.disk != "" {
			note = dlgMuted("* has partitions now   /dev/" + src.disk + " holds this installer")
		}
		i := chooseDialog(installerStepBanner(ver, "2 / 5  Select disk"), "Select target disk", []string{"Choose the disk to install GateNova on.", note}, items, "↑↓ Move   Enter Select   Esc Back")
		if i < 0 {
			return nil
		}
		target := disks[i]
		model := strings.TrimSpace(target.Model)
		if model == "" {
			model = "Disk"
		}
		bus := strings.ToUpper(strings.TrimSpace(target.Tran))
		desc := fmt.Sprintf("/dev/%s (%s · %s", target.Name, gib(target.Size), trunc(model, 20))
		if bus != "" {
			desc += " · " + bus
		}
		desc += ")"
		plan := []string{
			"Disk: " + desc,
			"",
			dlgBlue("Partition layout"),
			fmt.Sprintf("  %-11s %-9s %s", "Boot", "512 MiB", "Boot loader and kernel"),
			fmt.Sprintf("  %-11s %-9s %s", "System A", "1.5 GiB", "GateNova "+ver+", read-only"),
			fmt.Sprintf("  %-11s %-9s %s", "System B", "1.5 GiB", "Empty, for updates"),
			fmt.Sprintf("  %-11s %-9s %s", "Settings", "The rest", "Created on first boot"),
			"",
			dlgRed("All data on /dev/" + target.Name + " will be erased."),
		}
		confirm := chooseDialogButtons(installerStepBanner(ver, "3 / 5  Confirm"), "Confirm installation", plan, []button{
			{Label: "Back"},
			{Label: "Install"},
		}, 1, "←→ / Tab Switch   Enter Confirm   Esc Back")
		if confirm == 0 || confirm == -1 {
			continue
		}
		if confirm != 1 {
			return nil
		}
		if err := installWithProgress("/dev/"+target.Name, src, ver, installerStepBanner(ver, "4 / 5  Installing")); err != nil {
			return err
		}
		doneLines := []string{
			dlgGreen("GateNova " + ver + " is installed on /dev/" + target.Name + "."),
			"",
			dlgBlue("Before you start it"),
		}
		if src.root != "" {
			doneLines = append(doneLines,
				"  Virtual machine: remove the ISO from the CD drive",
				"  Physical machine: remove the installation USB drive")
		} else {
			doneLines = append(doneLines, "  Remove the installation USB drive (/dev/"+src.disk+")")
		}
		switch chooseDialog(installerStepBanner(ver, "5 / 5  Complete"), "Installation complete", doneLines, []item{
			{Label: "Reboot", Detail: "Start the installed system"},
			{Label: "Power off", Detail: "Shut down, then remove the media"},
			{Label: "Menu", Detail: "Back to the installer menu"},
		}, "↑↓ Move   Enter Select") {
		case 0:
			return exec.Command("systemctl", "reboot").Run()
		case 1:
			return exec.Command("systemctl", "poweroff").Run()
		default:
			return nil
		}
	}
}

func installWithProgress(disk string, src source, ver, banner string) error {
	enterInstaller()
	steps := []progressStep{
		{Label: "Prepare the partition layout", State: stepRunning},
		{Label: "Write the boot partition and system A", State: stepPending},
		{Label: "Finish writing to the disk", State: stepPending},
	}
	start := time.Now()
	tick := 0
	written := newDiskProgress(disk, src)
	percent := 0.0 // shown; it follows what is written without jumps
	lastR, lastC := -1, -1
	draw := func() {
		rows, cols := termSize()
		fullClear := rows != lastR || cols != lastC
		lastR, lastC = rows, cols
		body := append([]string{
			"Disk:     " + disk,
			"Version:  GateNova " + ver,
			"",
		}, progressLines(steps, tick, time.Since(start), percent)...)
		fmt.Print(hideCur)
		writeDialog(rows, cols, banner, "Installing GateNova", body, "Installing. Do not power off the machine.", fullClear, false)
	}
	defer fmt.Print(showCur)

	draw()
	defs, err := writeRepartDefs(src, ver)
	if err != nil {
		steps[0].State = stepFailed
		draw()
		return err
	}
	defer os.RemoveAll(defs)
	steps[0].State = stepDone
	steps[1].State = stepRunning
	draw()

	var logBuf bytes.Buffer
	doneCh := make(chan error, 1)
	go func() {
		cmd := exec.Command("systemd-repart", "--dry-run=no", "--empty=force", "--definitions="+defs, disk)
		cmd.Stdout, cmd.Stderr = &logBuf, &logBuf
		doneCh <- cmd.Run()
	}()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err = <-doneCh:
			goto repartDone
		case <-ticker.C:
			tick++
			percent += max(0, written.percent()-percent) / 3
			draw()
		}
	}
repartDone:
	if err != nil {
		steps[1].State = stepFailed
		draw()
		time.Sleep(400 * time.Millisecond)
		if msg := lastOutputLine(logBuf.String()); msg != "" {
			return fmt.Errorf("writing disk: %w\n%s", err, msg)
		}
		return fmt.Errorf("writing disk: %w", err)
	}
	steps[1].State = stepDone
	steps[2].State = stepRunning
	draw()

	syncDone := make(chan struct{})
	go func() {
		_ = exec.Command("sync").Run()
		close(syncDone)
	}()
	for {
		select {
		case <-syncDone:
			steps[2].State = stepDone
			for percent < 99.5 { // the last bit, in a moment
				percent += (100 - percent) / 2
				draw()
				time.Sleep(60 * time.Millisecond)
			}
			percent = 100
			draw()
			time.Sleep(450 * time.Millisecond)
			return nil
		case <-ticker.C:
			tick++
			percent += max(0, written.percent()-percent) / 3
			draw()
		}
	}
}

// diskProgress tells how much of an installation is on the disk, from what
// the kernel counts as written to it: systemd-repart does not say.
type diskProgress struct {
	stat     string // the disk's counters
	from     int64  // bytes written before
	expected int64  // bytes the installation writes, about
}

func newDiskProgress(disk string, src source) *diskProgress {
	p := &diskProgress{stat: "/sys/class/block/" + filepath.Base(disk) + "/stat"}
	p.from = p.bytes()
	size := func(partition string) int64 { // of a device in bytes
		b, _ := os.ReadFile("/sys/class/block/" + filepath.Base(partition) + "/size")
		n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		return n * 512
	}
	if src.espDir != "" {
		_ = filepath.WalkDir(src.espDir, func(_ string, d os.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				if fi, err := d.Info(); err == nil {
					p.expected += fi.Size()
				}
			}
			return nil
		})
	} else {
		p.expected += size(src.esp)
	}
	if src.root != "" {
		if fi, err := os.Stat(src.root); err == nil {
			p.expected += fi.Size()
		}
	} else if dev, err := exec.Command("findmnt", "-no", "SOURCE", "/").Output(); err == nil {
		p.expected += size(strings.TrimSpace(string(dev)))
	}
	return p
}

// bytes is what was ever written to the disk.
func (p *diskProgress) bytes() int64 {
	b, _ := os.ReadFile(p.stat)
	if f := strings.Fields(string(b)); len(f) > 6 {
		n, _ := strconv.ParseInt(f[6], 10, 64) // sectors of 512 bytes, always
		return n * 512
	}
	return 0
}

// percent stays below 100: only the end of the last step is the end.
func (p *diskProgress) percent() float64 {
	if p.expected <= 0 {
		return 0
	}
	return max(0, min(99, 99*float64(p.bytes()-p.from)/float64(p.expected)))
}

func lastOutputLine(out string) string {
	lines := strings.Split(out, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			return l
		}
	}
	return ""
}

// InstallTo installs without asking, for scripts and tests:
// novad install --disk /dev/sdX --yes.
func InstallTo(disk string) error {
	if resolved, err := filepath.EvalSymlinks(disk); err == nil {
		disk = resolved
	}
	devs, err := listDisks()
	if err != nil {
		return err
	}
	src, err := findSource(devs)
	if err != nil {
		return err
	}
	for _, d := range targets(devs, src) {
		if "/dev/"+d.Name == disk {
			return writeDisk(disk, src, os.Stderr)
		}
	}
	return fmt.Errorf("%s cannot be installed on: choose an unmounted disk of 8 GB (7.45 GiB) or more that GateNova is not running from", disk)
}

// repartDefinitions are the partitions an installation writes.
func repartDefinitions(src source, version string) map[string]string {
	// The active slot keeps its versioned label: the boot entry finds its
	// root by it, and updates use it to tell the slots apart. Both slots
	// get the full slot size, whatever size the running one has.
	size := "SizeMinBytes=" + SlotSize + "\nSizeMaxBytes=" + SlotSize + "\n"
	esp := "[Partition]\nType=esp\nCopyBlocks=" + src.esp + "\n"
	if src.espDir != "" {
		esp = "[Partition]\nType=esp\nLabel=esp\nFormat=vfat\nCopyFiles=" + src.espDir + ":/\n" +
			"SizeMinBytes=" + ESPSize + "\nSizeMaxBytes=" + ESPSize + "\n"
	}
	root := "auto"
	if src.root != "" {
		root = src.root
	}
	return map[string]string{
		"00-esp.conf":    esp,
		"10-root-a.conf": "[Partition]\nType=root\nLabel=gatenova_" + version + "\nCopyBlocks=" + root + "\n" + size,
		"11-root-b.conf": "[Partition]\nType=root\nLabel=_empty\n" + size,
	}
}

func writeRepartDefs(src source, version string) (string, error) {
	defs, err := os.MkdirTemp("", "gn-install")
	if err != nil {
		return "", err
	}
	for name, content := range repartDefinitions(src, version) {
		if err := os.WriteFile(filepath.Join(defs, name), []byte(content), 0o644); err != nil {
			_ = os.RemoveAll(defs)
			return "", err
		}
	}
	return defs, nil
}

func writeDisk(disk string, src source, log io.Writer) error {
	defs, err := writeRepartDefs(src, imageVersion())
	if err != nil {
		return err
	}
	defer os.RemoveAll(defs)
	cmd := exec.Command("systemd-repart", "--dry-run=no", "--empty=force", "--definitions="+defs, disk)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("writing disk: %w", err)
	}
	_ = exec.Command("sync").Run()
	return nil
}

// imageVersion reads IMAGE_VERSION from os-release (written by mkosi).
func imageVersion() string {
	b, err := os.ReadFile("/usr/lib/os-release")
	if err != nil {
		b, _ = os.ReadFile("/etc/os-release")
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "IMAGE_VERSION="); ok {
			return strings.Trim(v, `"'`)
		}
	}
	return "unknown"
}

// rootDisk returns the disk (e.g. "sdb") holding the running root.
func rootDisk() string { return mountDisk("/") }

// mountDisk returns the parent block device name (e.g. "sdb") backing mount.
func mountDisk(mount string) string {
	src, err := exec.Command("findmnt", "-no", "SOURCE", mount).Output()
	if err != nil {
		return ""
	}
	dev := strings.TrimSpace(string(src))
	if dev == "" {
		return ""
	}
	// Strip any "[subpath]" suffix findmnt may append.
	if i := strings.IndexByte(dev, '['); i >= 0 {
		dev = dev[:i]
	}
	if pk, err := exec.Command("lsblk", "-no", "PKNAME", dev).Output(); err == nil {
		if name := strings.TrimSpace(string(pk)); name != "" {
			return name
		}
	}
	if nm, err := exec.Command("lsblk", "-no", "NAME", dev).Output(); err == nil {
		return strings.TrimSpace(string(nm))
	}
	return ""
}
