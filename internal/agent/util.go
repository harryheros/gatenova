package agent

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

func osMode(m uint32) os.FileMode { return os.FileMode(m) }

func writeProc(path, val string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(val)
	return err
}

func setHostname(name string) error { return syscall.Sethostname([]byte(name)) }

func symlink(target, link string) error {
	_ = os.MkdirAll(filepath.Dir(link), 0o755)
	return os.Symlink(target, link)
}

// NIC describes a physical network interface for the setup screens.
type NIC struct {
	Name    string `json:"name"`
	MAC     string `json:"mac"`
	Driver  string `json:"driver"`
	Carrier bool   `json:"carrier"`
	SpeedMb int    `json:"speed_mbps"`
}

// ListNICs returns physical Ethernet devices (those backed by a bus
// device), sorted by name.
func ListNICs() []NIC {
	entries, _ := os.ReadDir("/sys/class/net")
	var out []NIC
	for _, e := range entries {
		base := "/sys/class/net/" + e.Name()
		if _, err := os.Stat(base + "/device"); err != nil {
			continue // virtual: bridges, ppp, veth, lo...
		}
		if t, _ := os.ReadFile(base + "/type"); strings.TrimSpace(string(t)) != "1" {
			continue // not Ethernet (e.g. wireless reports 1 too, kept)
		}
		n := NIC{Name: e.Name(), MAC: readTrim(base + "/address")}
		if link, err := os.Readlink(base + "/device/driver"); err == nil {
			n.Driver = filepath.Base(link)
		}
		n.Carrier = readTrim(base+"/carrier") == "1"
		if s := readTrim(base + "/speed"); s != "" && !strings.HasPrefix(s, "-") {
			n.SpeedMb = atoi(s)
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func DetectNICs() []string {
	var names []string
	for _, n := range ListNICs() {
		names = append(names, n.Name)
	}
	return names
}

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
