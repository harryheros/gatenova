package agent

import (
	"archive/tar"
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"gatenova/internal/config"
)

// versionRE matches an image version as systemd-sysupdate prints it.
var versionRE = regexp.MustCompile(`^[0-9][0-9A-Za-z.+~_-]*$`)

// MaxUpdateFile bounds an uploaded update file (a release's is about
// 200 MB: the compressed system and the boot file).
const MaxUpdateFile = 1 << 30

// updater holds where updates come from and go. Tests point it at
// temporary directories.
type updater struct {
	mu            sync.Mutex
	stage         string // uploaded update files, on the settings partition (/var is RAM)
	pubring       string // the release key updates must be signed with
	sysupdate     string
	defs          string   // the image's transfer definitions
	localDefs     string   // the same, reading from stage instead of a URL
	override      string   // /run/sysupdate.d: definitions with another URL take precedence
	installedFile string   // /run/gatenova/installed-version: clears automatically on reboot
	bootDirs      []string // EFI UKI directories to detect updates installed to the spare slot

	checkMu   sync.Mutex
	available string // from the last background check
	installed string // newer version installed in the spare slot, awaiting reboot
	checked   time.Time
}

func newUpdater() *updater {
	return &updater{
		stage:         StateDir + "/update",
		pubring:       "/etc/systemd/import-pubring.gpg",
		sysupdate:     "/usr/lib/systemd/systemd-sysupdate",
		defs:          "/usr/lib/sysupdate.d",
		localDefs:     "/run/gatenova/sysupdate-local",
		override:      "/run/sysupdate.d",
		installedFile: "/run/gatenova/installed-version",
		bootDirs:      []string{"/efi/EFI/Linux", "/boot/EFI/Linux"},
	}
}

// UpdateInfo describes the A/B system slots and where updates come from.
// Updates are handled by systemd-sysupdate: a new image is written to the
// inactive slot and becomes the default only after it boots successfully.
type UpdateInfo struct {
	Current   string        `json:"current"`
	Available string        `json:"available"`
	Installed string        `json:"installed,omitempty"`
	Output    string        `json:"output"`
	Supported bool          `json:"supported"`
	Offline   bool          `json:"offline"` // online checks are off
	Source    string        `json:"source"`  // a mirror's URL, or "" for GateNova's releases
	Staged    *StagedUpdate `json:"staged,omitempty"`
}

// StagedUpdate is an uploaded update file that passed the checks and waits
// to be installed.
type StagedUpdate struct {
	Version  string    `json:"version"`
	Size     int64     `json:"size"`
	Uploaded time.Time `json:"uploaded"`
	Signed   bool      `json:"signed"` // false only in the dry-run development mode
}

func (a *Agent) UpdateInfo() UpdateInfo {
	src := a.updateSettings()
	inst := a.installedUpdate()
	info := UpdateInfo{Current: a.Version, Installed: inst, Offline: src.Offline, Source: src.URL, Staged: a.upd.staged()}
	if a.sys.DryRun() {
		info.Supported = true
		return info
	}
	if src.Offline {
		_, err := os.Stat(a.upd.sysupdate)
		info.Supported = err == nil
		return info
	}
	var err error
	info.Available, info.Output, err = a.checkNew()
	if inst != "" && !versionNewer(info.Available, inst) {
		info.Available = ""
	}
	info.Supported = !errors.Is(err, fs.ErrNotExist) // otherwise not an A/B image
	return info
}

func (a *Agent) updateSettings() config.Update {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.running == nil {
		return config.Update{}
	}
	return a.running.Update
}

// checkNew asks the update server for a newer version.
func (a *Agent) checkNew() (version, output string, err error) {
	out, err := a.sys.Run(a.upd.sysupdate, "check-new")
	output = strings.TrimSpace(out)
	if err == nil {
		// The version is the last line; the lines before are its log.
		lines := strings.Split(output, "\n")
		if v := strings.TrimSpace(lines[len(lines)-1]); versionRE.MatchString(v) {
			version = v
		}
	}
	if !errors.Is(err, fs.ErrNotExist) {
		a.upd.checkMu.Lock()
		a.upd.available, a.upd.checked = version, time.Now()
		a.upd.checkMu.Unlock()
	}
	return version, output, err
}

// updateLoop checks for a new version once a day (unless online checks
// are off), so the interface can say one is available.
func (a *Agent) updateLoop() {
	if a.sys.DryRun() {
		return
	}
	time.Sleep(10 * time.Minute) // after the lines are up
	for {
		if a.updateSettings().Offline {
			a.upd.checkMu.Lock()
			a.upd.available = ""
			a.upd.checkMu.Unlock()
		} else if _, err := os.Stat(a.upd.sysupdate); err == nil {
			if v, _, _ := a.checkNew(); v != "" {
				slog.Info("update available", "version", v)
			}
		}
		time.Sleep(24 * time.Hour)
	}
}

// availableUpdate is the result of the last check ("" for none).
func (a *Agent) availableUpdate() string {
	a.upd.checkMu.Lock()
	defer a.upd.checkMu.Unlock()
	return a.upd.available
}

// bootUKIRE matches the boot entries systemd-sysupdate writes, with their
// boot counter: gatenova_<version>[+<tries left>[-<tries done>]].efi.
var bootUKIRE = regexp.MustCompile(`^gatenova_([0-9][0-9A-Za-z.+~_-]*?)(?:\+([0-9]+)(?:-[0-9]+)?)?\.efi$`)

// installedUpdate returns the newer GateNova version already written to the
// spare system slot and waiting for a reboot, or "" if none.
func (a *Agent) installedUpdate() string {
	a.upd.checkMu.Lock()
	best := a.upd.installed
	a.upd.checkMu.Unlock()
	if best != "" && !versionNewer(best, a.Version) {
		best = ""
	}
	if !a.sys.DryRun() {
		if a.upd.installedFile != "" {
			if b, err := os.ReadFile(a.upd.installedFile); err == nil {
				v := strings.TrimSpace(string(b))
				if versionRE.MatchString(v) && versionNewer(v, a.Version) && (best == "" || versionNewer(v, best)) {
					best = v
				}
			}
		}
		for _, dir := range a.upd.bootDirs {
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				m := bootUKIRE.FindStringSubmatch(e.Name())
				if m == nil || m[2] == "0" {
					// No tries left: that version failed to start and
					// the boot loader falls back to this one.
					continue
				}
				v := m[1]
				if versionNewer(v, a.Version) && (best == "" || versionNewer(v, best)) {
					best = v
				}
			}
		}
	}
	return best
}

func (a *Agent) recordInstalledUpdate(version string) {
	v := strings.TrimSpace(version)
	if v == "" || !versionRE.MatchString(v) {
		return
	}
	a.upd.checkMu.Lock()
	a.upd.installed = v
	if a.upd.available != "" && !versionNewer(a.upd.available, v) {
		a.upd.available = ""
	}
	a.upd.checkMu.Unlock()
	if !a.sys.DryRun() && a.upd.installedFile != "" {
		if err := os.MkdirAll(filepath.Dir(a.upd.installedFile), 0o755); err == nil {
			_ = atomicWrite(a.upd.installedFile, []byte(v+"\n"), 0o644)
		}
	}
}

func (a *Agent) InstallUpdate() (string, error) {
	if a.sys.DryRun() {
		if v := a.availableUpdate(); v != "" {
			a.recordInstalledUpdate(v)
		}
		return "dry-run: no update installed", nil
	}
	if a.updateSettings().Offline {
		return "", errors.New("online updates are turned off; upload an update file instead")
	}
	a.upd.mu.Lock()
	defer a.upd.mu.Unlock()
	target := a.availableUpdate()
	if target == "" {
		target, _, _ = a.checkNew()
	}
	a.events.Add(LevelInfo, "Installing system update")
	out, err := a.sys.Run(a.upd.sysupdate, "update")
	if err != nil {
		a.events.Add(LevelError, "Update failed")
		return out, err
	}
	if target == "" {
		target = a.installedUpdate()
	}
	a.recordInstalledUpdate(target)
	if target != "" {
		a.events.Add(LevelSuccess, "GateNova %s installed; reboot to switch to it", target)
	} else {
		a.events.Add(LevelSuccess, "Update installed; reboot to switch to the new version")
	}
	return out, nil
}

// applyUpdateSource points online updates at a mirror: definitions in
// /run/sysupdate.d take precedence over the image's. Without a mirror they
// are removed, and the image's URL (GateNova's releases) applies.
func (a *Agent) applyUpdateSource(u config.Update) bool {
	if a.sys.DryRun() {
		return true
	}
	entries, err := os.ReadDir(a.upd.defs)
	if err != nil {
		return false
	}
	ok := true
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".transfer") {
			continue
		}
		dst := filepath.Join(a.upd.override, e.Name())
		if u.URL == "" {
			if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
				ok = false
			}
			continue
		}
		src, err := os.ReadFile(filepath.Join(a.upd.defs, e.Name()))
		if err != nil {
			ok = false
			continue
		}
		if err := os.MkdirAll(a.upd.override, 0o755); err == nil {
			if err := atomicWrite(dst, rewriteSource(src, "", u.URL), 0o644); err != nil {
				ok = false
				slog.Warn("update source", "err", err)
			}
		} else {
			ok = false
		}
	}
	return ok
}

// rewriteSource changes the [Source] section of a transfer definition: a
// type ("" keeps it) and the path (a URL or a directory).
func rewriteSource(def []byte, typ, path string) []byte {
	var out strings.Builder
	section := ""
	for _, line := range strings.SplitAfter(string(def), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			section = t
		}
		if section == "[Source]" {
			switch {
			case typ != "" && strings.HasPrefix(t, "Type="):
				line = "Type=" + typ + "\n"
			case strings.HasPrefix(t, "Path="):
				line = "Path=" + path + "\n"
			}
		}
		out.WriteString(line)
	}
	return []byte(out.String())
}

var updateFileRE = regexp.MustCompile(`^gatenova-([0-9][0-9A-Za-z.+~_-]*)\.(root\.raw\.xz|efi)$`)

// ErrNotNewer refuses an update file that would not move the router
// forward: the boot menu starts the newest version, so an older one would
// never run.
var ErrNotNewer = errors.New("not newer")

// StageUpdate reads an update file (gatenova-<version>.update: a tar of
// the release's system image, boot file, SHA256SUMS and its signature)
// into the staging directory and checks it: the signature must be by the
// GateNova release key built into this image, every file must match its
// checksum, and the version must be newer than the running one. Nothing is
// installed yet.
func (a *Agent) StageUpdate(r io.Reader, size int64) (*StagedUpdate, error) {
	u := a.upd
	u.mu.Lock()
	defer u.mu.Unlock()
	if err := os.RemoveAll(u.stage); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(u.stage, 0o700); err != nil {
		return nil, err
	}
	fail := func(err error) (*StagedUpdate, error) {
		_ = os.RemoveAll(u.stage)
		return nil, err
	}
	if size > 0 {
		var st syscall.Statfs_t
		if syscall.Statfs(u.stage, &st) == nil {
			need := size + 32<<20
			if free := int64(st.Bavail) * st.Bsize; free < need {
				return fail(fmt.Errorf("not enough space on the settings partition: %s free, needs %s", mib(uint64(free)), mib(uint64(need))))
			}
		}
	}

	sums := map[string]string{} // file → sha256 as computed while writing
	var total int64
	tr := tar.NewReader(r)
	notUpdate := errors.New("this is not a GateNova update file (gatenova-<version>.update)")
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if total == 0 {
				return fail(notUpdate)
			}
			return fail(fmt.Errorf("the update file is incomplete or damaged: %w", err))
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir && (name == "" || name == ".") {
			continue
		}
		if h.Typeflag != tar.TypeReg || strings.Contains(name, "/") ||
			(name != "SHA256SUMS" && name != "SHA256SUMS.gpg" && !updateFileRE.MatchString(name)) {
			return fail(notUpdate)
		}
		if _, dup := sums[name]; dup || h.Size < 0 || h.Size > MaxUpdateFile-total {
			return fail(notUpdate)
		}
		if (name == "SHA256SUMS" || name == "SHA256SUMS.gpg") && h.Size > 1<<20 {
			return fail(notUpdate)
		}
		f, err := os.OpenFile(filepath.Join(u.stage, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fail(err)
		}
		hash := sha256.New()
		n, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(tr, h.Size))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil && n != h.Size {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			if errors.Is(err, syscall.ENOSPC) {
				return fail(errors.New("not enough space on the settings partition for this update file"))
			}
			return fail(fmt.Errorf("the update file is incomplete or damaged: %w", err))
		}
		total += n
		sums[name] = hex.EncodeToString(hash.Sum(nil))
	}

	// Exactly one system image and one boot file, of the same version.
	version := ""
	parts := map[string]bool{}
	for name := range sums {
		if m := updateFileRE.FindStringSubmatch(name); m != nil {
			if version != "" && m[1] != version {
				return fail(notUpdate)
			}
			version = m[1]
			parts[m[2]] = true
		}
	}
	if version == "" || !parts["root.raw.xz"] || !parts["efi"] || sums["SHA256SUMS"] == "" || sums["SHA256SUMS.gpg"] == "" {
		return fail(notUpdate)
	}

	signed := false
	if !a.sys.DryRun() {
		if err := verifySignature(u.pubring, filepath.Join(u.stage, "SHA256SUMS.gpg"), filepath.Join(u.stage, "SHA256SUMS")); err != nil {
			return fail(err)
		}
		signed = true
	}
	listed, err := readSums(filepath.Join(u.stage, "SHA256SUMS"))
	if err != nil {
		return fail(err)
	}
	for name, sum := range sums {
		if !updateFileRE.MatchString(name) {
			continue
		}
		if listed[name] == "" {
			return fail(fmt.Errorf("%s is not listed in the signed checksums", name))
		}
		if listed[name] != sum {
			return fail(fmt.Errorf("%s does not match its signed checksum: the file is damaged", name))
		}
	}
	if !versionNewer(version, a.Version) {
		return fail(fmt.Errorf("%w: this file holds GateNova %s and %s is running. Only a newer version can be installed this way; to go back, choose the previous version in the boot menu", ErrNotNewer, version, a.Version))
	}
	st := &StagedUpdate{Version: version, Size: total, Uploaded: time.Now().UTC(), Signed: signed}
	b, _ := json.Marshal(st)
	if err := atomicWrite(filepath.Join(u.stage, "staged.json"), b, 0o600); err != nil {
		return fail(err)
	}
	a.events.Add(LevelInfo, "Update file for GateNova %s uploaded and checked", version)
	return st, nil
}

// staged returns the update waiting to be installed, if any.
func (u *updater) staged() *StagedUpdate {
	b, err := os.ReadFile(filepath.Join(u.stage, "staged.json"))
	if err != nil {
		return nil
	}
	var st StagedUpdate
	if json.Unmarshal(b, &st) != nil || !versionRE.MatchString(st.Version) {
		return nil
	}
	return &st
}

// DiscardStagedUpdate deletes an uploaded update file.
func (a *Agent) DiscardStagedUpdate() error {
	a.upd.mu.Lock()
	defer a.upd.mu.Unlock()
	return os.RemoveAll(a.upd.stage)
}

// InstallStagedUpdate writes the uploaded version into the spare system
// slot, the same way an online update does, then deletes the upload.
func (a *Agent) InstallStagedUpdate(version string) (string, error) {
	u := a.upd
	u.mu.Lock()
	defer u.mu.Unlock()
	st := u.staged()
	if st == nil {
		return "", errors.New("no update file has been uploaded")
	}
	if st.Version != version {
		return "", fmt.Errorf("the uploaded file holds version %s, not %s", st.Version, version)
	}
	if a.sys.DryRun() {
		_ = os.RemoveAll(u.stage)
		a.recordInstalledUpdate(version)
		return "dry-run: no update installed", nil
	}
	if err := os.RemoveAll(u.localDefs); err != nil {
		return "", err
	}
	if err := os.MkdirAll(u.localDefs, 0o755); err != nil {
		return "", err
	}
	entries, err := os.ReadDir(u.defs)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".transfer") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(u.defs, e.Name()))
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(u.localDefs, e.Name()), rewriteSource(src, "regular-file", u.stage), 0o644); err != nil {
			return "", err
		}
	}
	a.events.Add(LevelInfo, "Installing GateNova %s from an uploaded file", version)
	out, err := a.sys.Run(u.sysupdate, "--definitions="+u.localDefs, "update", version)
	if err != nil {
		a.events.Add(LevelError, "Installing the uploaded update failed")
		return out, err
	}
	_ = os.RemoveAll(u.stage)
	a.recordInstalledUpdate(version)
	a.events.Add(LevelSuccess, "GateNova %s installed; reboot to switch to it", version)
	return out, nil
}

// verifySignature checks that sig is a good signature of data by a key in
// pubring, the way systemd-sysupdate checks online updates.
func verifySignature(pubring, sig, data string) error {
	if _, err := os.Stat(pubring); err != nil {
		return errors.New("no release key is installed to check updates with")
	}
	home, err := os.MkdirTemp("", "gn-gpg-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(home)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "gpg", "--homedir", home, "--no-options", "--no-default-keyring", "--no-auto-key-locate",
		"--no-auto-check-trustdb", "--batch", "--trust-model=always", "--keyring="+pubring, "--status-fd=1", "--verify", sig, data)
	out, err := cmd.Output()
	s := string(out)
	if err != nil || !strings.Contains(s, "[GNUPG:] VALIDSIG ") || !strings.Contains(s, "[GNUPG:] GOODSIG ") ||
		strings.Contains(s, "[GNUPG:] REVKEYSIG ") || strings.Contains(s, "[GNUPG:] EXPKEYSIG ") {
		return errors.New("update file is not validly signed by GateNova (the signature does not match the installed release key)")
	}
	return nil
}

// readSums reads a SHA256SUMS file: "<hex>  <name>" (or " *<name>").
func readSums(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		sum, name, ok := strings.Cut(sc.Text(), " ")
		if !ok || len(sum) != 64 {
			continue
		}
		out[strings.TrimPrefix(strings.TrimSpace(name), "*")] = strings.ToLower(sum)
	}
	return out, sc.Err()
}

// versionNewer compares release versions like 1.2.10 and 1.2.9 part by part,
// treating pre-release suffixes (e.g. 1.1.0-rc1) as older than the final
// release (1.1.0) and non-numeric dev builds as older than numeric releases.
func versionNewer(a, b string) bool {
	splitCore := func(v string) (core []string, pre string) {
		if i := strings.IndexAny(v, "-~"); i >= 0 {
			pre = v[i+1:]
			v = v[:i]
		}
		return strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '+' || r == '_' }), pre
	}
	pa, preA := splitCore(a)
	pb, preB := splitCore(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		if i >= len(pa) {
			return false
		}
		if i >= len(pb) {
			return true
		}
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		switch {
		case ea == nil && eb == nil:
			if na != nb {
				return na > nb
			}
		case ea == nil && eb != nil:
			return true // numeric release beats non-numeric (e.g. "dev")
		case ea != nil && eb == nil:
			return false
		case pa[i] != pb[i]:
			return pa[i] > pb[i]
		}
	}
	if preA == preB {
		return false
	}
	if preA == "" {
		return true // final release beats pre-release
	}
	if preB == "" {
		return false
	}
	return preA > preB
}
