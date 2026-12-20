package agent

import (
	"bufio"
	"net"
	"os"
	"strings"
	"sync"
)

var (
	ouiOnce   sync.Once
	ouiSystem map[string]string
)

// ouiPaths are the standard locations where Linux distributions install the
// IEEE OUI registry (Debian package ieee-data / hwdata).
var ouiPaths = []string{
	"/usr/share/ieee-data/oui.txt",
	"/usr/share/hwdata/oui.txt",
	"/usr/share/misc/oui.txt",
}

// LookupVendor returns a short manufacturer name for a MAC address, using the
// system IEEE OUI registry (when installed) and a built-in table of common
// hardware and virtualization prefixes. Locally administered randomized MACs
// (iOS/Android/Windows Private Wi-Fi Address) return "Private MAC".
func LookupVendor(mac string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) < 3 {
		return ""
	}
	// Ignore multicast/broadcast addresses.
	if hw[0]&0x01 != 0 {
		return ""
	}
	prefix := hexByte(hw[0]) + hexByte(hw[1]) + hexByte(hw[2])
	if v := lookupSystemOUI(prefix); v != "" {
		return v
	}
	if v, ok := builtinOUI[prefix]; ok {
		return v
	}
	// Locally administered bit (bit 1 of the first octet): used by modern
	// phones, laptops, and containers for randomized / virtual MACs.
	if hw[0]&0x02 != 0 {
		return "Private MAC"
	}
	return ""
}

func hexByte(b byte) string {
	const digits = "0123456789ABCDEF"
	return string([]byte{digits[b>>4], digits[b&0x0f]})
}

func lookupSystemOUI(prefix string) string {
	ouiOnce.Do(func() {
		for _, p := range ouiPaths {
			if m := parseOUITextFile(p); len(m) > 0 {
				ouiSystem = m
				return
			}
		}
	})
	if ouiSystem == nil {
		return ""
	}
	return ouiSystem[prefix]
}

// parseOUITextFile parses standard IEEE oui.txt lines of the form:
//
//	3C22FB     (base 16)		Apple, Inc.
//	3C-22-FB   (hex)		Apple, Inc.
func parseOUITextFile(path string) map[string]string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	out := make(map[string]string, 4096)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		idx := strings.Index(line, "(base 16)")
		if idx < 6 {
			continue
		}
		prefix := strings.ToUpper(strings.TrimSpace(line[:idx]))
		if len(prefix) != 6 {
			continue
		}
		name := cleanVendorName(strings.TrimSpace(line[idx+len("(base 16)"):]))
		if name != "" {
			out[prefix] = name
		}
	}
	return out
}

// cleanVendorName shortens verbose IEEE registrant strings into calm,
// recognizable brand names for the Devices table.
func cleanVendorName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "Private") {
		return ""
	}
	low := strings.ToLower(s)
	for _, brand := range brandAliases {
		if strings.Contains(low, brand.match) {
			return brand.label
		}
	}
	// Trim trailing legal suffixes cleanly for all other vendors, until
	// none is left: "Acme Networking Systems, Inc." loses ", Inc." and
	// then " Systems".
	s = strings.TrimRight(s, "., ")
	for trimmed := true; trimmed; {
		trimmed = false
		for _, suf := range []string{
			" Incorporated", " Corporation", " Technologies", " Technology",
			" Electronics", " Semiconductor", " Communications", " Systems",
			" Co., Ltd", " Co.,Ltd", " Co. Ltd", " Co.,", " Corp", " Inc", " Ltd", " LLC", " GmbH", " S.A", " B.V",
		} {
			if len(s) > len(suf)+2 && strings.EqualFold(s[len(s)-len(suf):], suf) {
				s = strings.TrimRight(s[:len(s)-len(suf)], "., ")
				trimmed = true
			}
		}
	}
	if len(s) > 28 {
		s = strings.TrimSpace(s[:28])
	}
	return s
}

var brandAliases = []struct{ match, label string }{
	{"apple, inc", "Apple"},
	{"samsung electro", "Samsung"},
	{"google, inc", "Google"},
	{"google llc", "Google"},
	{"xiaomi", "Xiaomi"},
	{"huawei", "Huawei"},
	{"honor device", "Honor"},
	{"oneplus", "OnePlus"},
	{"oppo", "OPPO"},
	{"vivo mobile", "vivo"},
	{"intel corp", "Intel"},
	{"realtek", "Realtek"},
	{"broadcom", "Broadcom"},
	{"qualcomm", "Qualcomm"},
	{"mediatek", "MediaTek"},
	{"espressif", "Espressif"},
	{"raspberry pi", "Raspberry Pi"},
	{"asustek", "ASUS"},
	{"tp-link", "TP-Link"},
	{"ubiquiti", "Ubiquiti"},
	{"synology", "Synology"},
	{"qnap", "QNAP"},
	{"mikrotik", "MikroTik"},
	{"routerboard", "MikroTik"},
	{"netgear", "NETGEAR"},
	{"cisco", "Cisco"},
	{"linksys", "Linksys"},
	{"dell inc", "Dell"},
	{"hewlett packard", "HP"},
	{"hp inc", "HP"},
	{"lenovo", "Lenovo"},
	{"microsoft", "Microsoft"},
	{"sony interactive", "PlayStation"},
	{"sony corp", "Sony"},
	{"lg electronics", "LG"},
	{"nintendo", "Nintendo"},
	{"valve corp", "Valve"},
	{"amazon tech", "Amazon"},
	{"roku, inc", "Roku"},
	{"sonos, inc", "Sonos"},
	{"signify", "Philips Hue"},
	{"philips lighting", "Philips Hue"},
	{"hikvision", "Hikvision"},
	{"dahua", "Dahua"},
	{"vmware", "VMware"},
	{"proxmox", "Proxmox"},
	{"qemu", "QEMU"},
	{"pcs computer systems", "VirtualBox"},
	{"cadmus computer", "VirtualBox"},
	{"parallels", "Parallels"},
	{"tuya smart", "Tuya"},
	{"shelly", "Shelly"},
	{"allterco", "Shelly"},
	{"brother industries", "Brother"},
	{"seiko epson", "Epson"},
	{"canon inc", "Canon"},
	{"anker", "Anker"},
	{"eufy", "eufy"},
	{"ring llc", "Ring"},
	{"nest labs", "Google Nest"},
	{"wyze labs", "Wyze"},
	{"reolink", "Reolink"},
	{"bambu lab", "Bambu Lab"},
	{"tesla, inc", "Tesla"},
	{"d-link", "D-Link"},
	{"zyxel", "Zyxel"},
	{"gl technologies", "GL.iNet"},
	{"aruba", "Aruba"},
	{"super micro", "Supermicro"},
	{"gigabyte", "Gigabyte"},
	{"micro-star", "MSI"},
	{"asrock", "ASRock"},
	{"nvidia", "NVIDIA"},
	{"amd", "AMD"},
}

// builtinOUI covers common virtualization, networking, compute, mobile, and
// IoT OUI prefixes when the system oui.txt file is not present (e.g. dry-run
// or minimal images).
var builtinOUI = map[string]string{
	// Virtualization & hypervisors
	"000C29": "VMware",
	"005056": "VMware",
	"000569": "VMware",
	"001C14": "VMware",
	"525400": "QEMU/KVM",
	"BC2411": "Proxmox",
	"080027": "VirtualBox",
	"0A0027": "VirtualBox",
	"00155D": "Hyper-V",
	"00163E": "Xen",
	"001C42": "Parallels",
	"0242AC": "Docker",

	// Apple
	"3C22FB": "Apple",
	"A483E7": "Apple",
	"F01898": "Apple",
	"ACDE48": "Apple",
	"D0034B": "Apple",
	"F45C89": "Apple",
	"8C8590": "Apple",
	"147DDA": "Apple",
	"28CFE9": "Apple",
	"705681": "Apple",
	"BC926B": "Apple",
	"D83062": "Apple",
	"001CB3": "Apple",
	"002500": "Apple",

	// Raspberry Pi & SBCs
	"B827EB": "Raspberry Pi",
	"DCA632": "Raspberry Pi",
	"E45F01": "Raspberry Pi",
	"D83ADD": "Raspberry Pi",
	"2CCF67": "Raspberry Pi",

	// Intel / Realtek / Broadcom NICs
	"001B21": "Intel",
	"001E67": "Intel",
	"0024D7": "Intel",
	"3C970E": "Intel",
	"4C3488": "Intel",
	"6805CA": "Intel",
	"8C8D28": "Intel",
	"A0369F": "Intel",
	"B49691": "Intel",
	"D8BBC1": "Intel",
	"00E04C": "Realtek",
	"52544C": "Realtek",
	"001018": "Broadcom",

	// NAS & Servers
	"001132": "Synology",
	"9009D0": "Synology",
	"245EBE": "QNAP",
	"00089B": "QNAP",
	"002590": "Supermicro",
	"0CC47A": "Supermicro",
	"AC1F6B": "Supermicro",
	"3CECEF": "Supermicro",

	// Networking gear
	"0418D6": "Ubiquiti",
	"18E829": "Ubiquiti",
	"245A4C": "Ubiquiti",
	"44D9E7": "Ubiquiti",
	"687251": "Ubiquiti",
	"7483C2": "Ubiquiti",
	"788A20": "Ubiquiti",
	"802AA8": "Ubiquiti",
	"B4FBE4": "Ubiquiti",
	"D021F9": "Ubiquiti",
	"E063DA": "Ubiquiti",
	"F09FC2": "Ubiquiti",
	"FC3497": "ASUS",
	"04D4C4": "ASUS",
	"2CFDA1": "ASUS",
	"38D547": "ASUS",
	"B06EBF": "ASUS",
	"50C7BF": "TP-Link",
	"60E327": "TP-Link",
	"98DAC4": "TP-Link",
	"B0BE76": "TP-Link",
	"C025E9": "TP-Link",
	"4C5E0C": "MikroTik",
	"64D154": "MikroTik",
	"744D28": "MikroTik",
	"B869F4": "MikroTik",
	"CC2DE0": "MikroTik",
	"D4CA6D": "MikroTik",
	"E48D8C": "MikroTik",
	"9483C4": "GL.iNet",

	// IoT & Smart Home
	"240AC4": "Espressif",
	"30AEA4": "Espressif",
	"3C71BF": "Espressif",
	"5CCF7F": "Espressif",
	"84CCA8": "Espressif",
	"A4CF12": "Espressif",
	"B4E62D": "Espressif",
	"C82B96": "Espressif",
	"CC50E3": "Espressif",
	"DC4F22": "Espressif",
	"ECFAB1": "Espressif",
	"001788": "Philips Hue",
	"ECB5FA": "Philips Hue",
	"000E58": "Sonos",
	"5CAAFD": "Sonos",
	"7828CA": "Sonos",
	"949F3E": "Sonos",
	"B8E937": "Sonos",
	"18B430": "Google Nest",
	"641666": "Google Nest",

	// Mobile, TV & Gaming
	"3C5AB4": "Google",
	"546009": "Google",
	"F4F5D8": "Google",
	"001632": "Samsung",
	"244B81": "Samsung",
	"5001BB": "Samsung",
	"8425DB": "Samsung",
	"CC07AB": "Samsung",
	"286C07": "Xiaomi",
	"34CE00": "Xiaomi",
	"64B473": "Xiaomi",
	"7811DC": "Xiaomi",
	"7C1DD9": "Xiaomi",
	"F8A45F": "Xiaomi",
	"00E0FC": "Huawei",
	"4846FB": "Huawei",
	"70723C": "Huawei",
	"D46AA8": "Huawei",
	"001D0F": "TP-Link",
	"001B77": "Intel",
	"7C2EDB": "PlayStation",
	"00D9D1": "PlayStation",
	"98B6E9": "Nintendo",
	"001F32": "Nintendo",
	"7C1E52": "Microsoft",
	"281878": "Microsoft",
	"DC5360": "Intel",
	"B0C554": "D-Link",
	"00044B": "NVIDIA",
	"48B02D": "NVIDIA",
	"B83E59": "Roku",
	"D83134": "Roku",
	"44650D": "Amazon",
	"74C246": "Amazon",
	"FC65DE": "Amazon",
	"C05627": "Belkin",
	"4419B6": "Hikvision",
	"BCAD28": "Hikvision",
	"3CEF8C": "Dahua",
	"9002A9": "Dahua",
}
