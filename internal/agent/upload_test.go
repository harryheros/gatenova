package agent

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"gatenova/internal/config"
)

// signer is a throwaway OpenPGP key, like the GateNova release key.
type signer struct {
	home, pubring string
}

func newSigner(t *testing.T) signer {
	t.Helper()
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not installed")
	}
	// gpg-agent's socket path must be short: use a directory under /tmp.
	home, err := os.MkdirTemp("/tmp", "gn-gpg-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--homedir", home, "--kill", "gpg-agent").Run()
		_ = os.RemoveAll(home)
	})
	s := signer{home: home, pubring: filepath.Join(t.TempDir(), "import-pubring.gpg")}
	s.gpg(t, "--quick-generate-key", "GateNova test <test@example.invalid>", "ed25519", "sign", "never")
	pub := s.gpg(t, "--export")
	if err := os.WriteFile(s.pubring, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s signer) gpg(t *testing.T, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("gpg", append([]string{"--homedir", s.home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("gpg %v: %v\n%s", args, err, ee.Stderr)
		}
		t.Fatal(err)
	}
	return out
}

func (s signer) sign(t *testing.T, data []byte) []byte {
	t.Helper()
	dir := t.TempDir()
	in := filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(in, data, 0o644); err != nil {
		t.Fatal(err)
	}
	s.gpg(t, "--detach-sign", "-o", in+".gpg", in)
	b, err := os.ReadFile(in + ".gpg")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type tarFile struct {
	name string
	data []byte
}

func makeTar(t *testing.T, files []tarFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// release builds gatenova-<version>.update the way make release-assets
// does: the system image, the boot file, SHA256SUMS of both and its
// signature. edit may change the files before they are packed.
func release(t *testing.T, s signer, version string, edit func(files []tarFile) []tarFile) []byte {
	t.Helper()
	root, efi := random(70<<10), random(30<<10)
	sums := ""
	for _, f := range []tarFile{{"gatenova-" + version + ".root.raw.xz", root}, {"gatenova-" + version + ".efi", efi}} {
		sums += fmt.Sprintf("%x  %s\n", sha256.Sum256(f.data), f.name)
	}
	files := []tarFile{
		{"gatenova-" + version + ".root.raw.xz", root},
		{"gatenova-" + version + ".efi", efi},
		{"SHA256SUMS", []byte(sums)},
		{"SHA256SUMS.gpg", s.sign(t, []byte(sums))},
	}
	if edit != nil {
		files = edit(files)
	}
	return makeTar(t, files)
}

// updateSys acts as a real system: it records the commands it is asked to
// run (systemd-sysupdate among them) without running them.
type updateSys struct {
	*Dry
	mu  sync.Mutex
	ran []string
}

func (*updateSys) DryRun() bool { return false }
func (u *updateSys) Run(name string, args ...string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.ran = append(u.ran, strings.Join(append([]string{name}, args...), " "))
	return "", nil
}

func newUpdateAgent(t *testing.T, s signer, version string) (*Agent, *updateSys) {
	t.Helper()
	sys := &updateSys{Dry: &Dry{Root: t.TempDir()}}
	a := New(sys, version)
	dir := t.TempDir()
	a.upd.stage = filepath.Join(dir, "persist", "update")
	a.upd.pubring = s.pubring
	a.upd.sysupdate = "/usr/lib/systemd/systemd-sysupdate"
	a.upd.defs = filepath.Join(dir, "defs")
	a.upd.localDefs = filepath.Join(dir, "local")
	a.upd.override = filepath.Join(dir, "override")
	if err := os.MkdirAll(a.upd.defs, 0o755); err != nil {
		t.Fatal(err)
	}
	// The image's own transfer definitions, as make image installs them.
	srcs, _ := filepath.Glob("../../image/sysupdate.d/*.transfer")
	if len(srcs) != 2 {
		t.Fatalf("transfer definitions not found: %v", srcs)
	}
	for _, p := range srcs {
		b, _ := os.ReadFile(p)
		b = bytes.ReplaceAll(b, []byte("@GN_UPDATE_URL@"), []byte("https://github.com/harryheros/gatenova/releases/latest/download/"))
		if err := os.WriteFile(filepath.Join(a.upd.defs, filepath.Base(p)), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return a, sys
}

// An update file that is signed with the release key, matches its
// checksums and holds a newer version is accepted and installed into the
// spare slot from the uploaded files, the way an online update would be.
func TestUploadedUpdateInstalls(t *testing.T) {
	s := newSigner(t)
	a, sys := newUpdateAgent(t, s, "1.1.0")
	file := release(t, s, "1.2.0", nil)
	st, err := a.StageUpdate(bytes.NewReader(file), int64(len(file)))
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "1.2.0" || !st.Signed {
		t.Fatalf("staged %+v", st)
	}
	if got := a.UpdateInfo().Staged; got == nil || got.Version != "1.2.0" {
		t.Fatalf("update info does not show the staged file: %+v", got)
	}
	if _, err := a.InstallStagedUpdate("1.3.0"); err == nil {
		t.Error("installed another version than the one uploaded")
	}
	if _, err := a.InstallStagedUpdate("1.2.0"); err != nil {
		t.Fatal(err)
	}
	want := "/usr/lib/systemd/systemd-sysupdate --definitions=" + a.upd.localDefs + " update 1.2.0"
	if len(sys.ran) == 0 || sys.ran[len(sys.ran)-1] != want {
		t.Fatalf("ran %q, want %q", sys.ran, want)
	}
	for _, name := range []string{"50-root.transfer", "60-uki.transfer"} {
		b, err := os.ReadFile(filepath.Join(a.upd.localDefs, name))
		if err != nil {
			t.Fatal(err)
		}
		def := string(b)
		if !strings.Contains(def, "Type=regular-file\nPath="+a.upd.stage+"\n") || strings.Contains(def, "github.com") {
			t.Errorf("%s does not read the uploaded files:\n%s", name, def)
		}
		// The target side is the image's, unchanged.
		if !strings.Contains(def, "[Target]") || !strings.Contains(def, "MatchPattern=gatenova_@v") {
			t.Errorf("%s lost its target:\n%s", name, def)
		}
	}
	if _, err := os.Stat(a.upd.stage); !os.IsNotExist(err) {
		t.Error("the uploaded files were kept after installing")
	}
}

// Everything that is not a genuine, intact, newer GateNova update is
// refused, and nothing is left behind.
func TestUploadedUpdateRefused(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	cases := []struct {
		name, want string
		file       func() []byte
	}{
		{"signed by another key", "not validly signed by GateNova", func() []byte {
			return release(t, s, "1.2.0", func(f []tarFile) []tarFile {
				f[3].data = other.sign(t, f[2].data)
				return f
			})
		}},
		{"no signature", "not a GateNova update file", func() []byte {
			return release(t, s, "1.2.0", func(f []tarFile) []tarFile { return f[:3] })
		}},
		{"damaged system image", "does not match its signed checksum", func() []byte {
			return release(t, s, "1.2.0", func(f []tarFile) []tarFile {
				f[0].data[100] ^= 1
				return f
			})
		}},
		{"checksums edited after signing", "not validly signed by GateNova", func() []byte {
			return release(t, s, "1.2.0", func(f []tarFile) []tarFile {
				f[0].data[100] ^= 1
				f[2].data = []byte(fmt.Sprintf("%x  %s\n%x  %s\n", sha256.Sum256(f[0].data), f[0].name, sha256.Sum256(f[1].data), f[1].name))
				return f
			})
		}},
		{"older version", "only a newer version", func() []byte { return release(t, s, "1.0.3", nil) }},
		{"same version", "only a newer version", func() []byte { return release(t, s, "1.1.0", nil) }},
		{"a path outside the directory", "not a GateNova update file", func() []byte {
			return release(t, s, "1.2.0", func(f []tarFile) []tarFile { return append(f, tarFile{"../../etc/shadow", []byte("x")}) })
		}},
		{"an extra file", "not a GateNova update file", func() []byte {
			return release(t, s, "1.2.0", func(f []tarFile) []tarFile { return append(f, tarFile{"install.sh", []byte("x")}) })
		}},
		{"two versions mixed", "not a GateNova update file", func() []byte {
			return release(t, s, "1.2.0", func(f []tarFile) []tarFile {
				f[1].name = "gatenova-1.2.1.efi"
				return f
			})
		}},
		{"not a tar file", "not a GateNova update file", func() []byte { return random(4096) }},
		{"cut short", "incomplete or damaged", func() []byte {
			f := release(t, s, "1.2.0", nil)
			return f[:len(f)/2]
		}},
	}
	for _, c := range cases {
		a, _ := newUpdateAgent(t, s, "1.1.0")
		file := c.file()
		_, err := a.StageUpdate(bytes.NewReader(file), int64(len(file)))
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(c.want)) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
		if _, serr := os.Stat(a.upd.stage); !os.IsNotExist(serr) {
			t.Errorf("%s: files left in the staging directory", c.name)
		}
		if a.UpdateInfo().Staged != nil {
			t.Errorf("%s: reported as staged", c.name)
		}
	}
}

// A mirror on the local network replaces the update URL of the image's
// definitions; without one, the overrides go away.
func TestUpdateMirror(t *testing.T) {
	s := newSigner(t)
	a, _ := newUpdateAgent(t, s, "1.1.0")
	a.applyUpdateSource(updateURL("http://mirror.lan/gatenova/"))
	b, err := os.ReadFile(filepath.Join(a.upd.override, "50-root.transfer"))
	if err != nil || !strings.Contains(string(b), "Type=url-file\nPath=http://mirror.lan/gatenova/\n") {
		t.Fatalf("mirror not set: %v\n%s", err, b)
	}
	a.applyUpdateSource(updateURL(""))
	if left, _ := filepath.Glob(filepath.Join(a.upd.override, "*")); len(left) != 0 {
		t.Errorf("overrides left without a mirror: %v", left)
	}
}

func TestVersionNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"1.1.0", "1.0.3", true}, {"1.0.10", "1.0.9", true}, {"1.0.3", "1.1.0", false},
		{"1.1.0", "1.1.0", false}, {"1.1.0.1", "1.1.0", true}, {"2.0.0", "10.0.0", false},
	} {
		if got := versionNewer(c.a, c.b); got != c.want {
			t.Errorf("versionNewer(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func updateURL(u string) config.Update { return config.Update{URL: u} }
