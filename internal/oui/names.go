package oui

import (
	"regexp"
	"strings"
	"unicode"
)

// brands are registrants better known by another name, or spelled in many
// ways. A match starts at a word: "cisco" is not in "San Francisco".
var brands = []struct{ match, name string }{
	{"3com", "3Com"},
	{"amazon tech", "Amazon"},
	{"amd", "AMD"},
	{"apple, inc", "Apple"},
	{"arris", "ARRIS"},
	{"asrock", "ASRock"},
	{"asustek", "ASUS"},
	{"avm audio", "AVM"},
	{"avm gmbh", "AVM"},
	{"azurewave", "AzureWave"},
	{"belkin", "Belkin"},
	{"bose corp", "Bose"},
	{"broadcom", "Broadcom"},
	{"buffalo", "Buffalo"},
	{"brother industries", "Brother"},
	{"canon inc", "Canon"},
	{"cisco-linksys", "Linksys"},
	{"cisco meraki", "Cisco Meraki"},
	{"cisco", "Cisco"},
	{"commscope", "CommScope"},
	{"d-link", "D-Link"},
	{"zhejiang dahua", "Dahua"},
	{"dell inc", "Dell"},
	{"dell emc", "Dell"},
	{"dji", "DJI"},
	{"ecobee", "ecobee"},
	{"eero", "eero"},
	{"espressif", "Espressif"},
	{"ezviz", "EZVIZ"},
	{"fiberhome", "FiberHome"},
	{"fn-link", "FN-LINK"},
	{"fortinet", "Fortinet"},
	{"fritz! tech", "AVM"},
	{"foxconn", "Foxconn"},
	{"fujitsu", "Fujitsu"},
	{"gl technologies", "GL.iNet"},
	{"gd midea", "Midea"},
	{"giga-byte", "Gigabyte"},
	{"google, inc", "Google"},
	{"h3c", "H3C"},
	{"haier", "Haier"},
	{"hikvision", "Hikvision"},
	{"hewlett packard enterprise", "HPE"},
	{"hewlett packard", "HP"},
	{"hewlett-packard", "HP"},
	{"hon hai", "Foxconn"},
	{"honor device", "Honor"},
	{"hp inc", "HP"},
	{"htc corp", "HTC"},
	{"huawei", "Huawei"},
	{"infinix", "Infinix"},
	{"intel corp", "Intel"},
	{"intel wireless", "Intel"},
	{"juniper networks", "Juniper"},
	{"motorola mobility", "Motorola"},
	{"lcfc", "Lenovo"},
	{"lenovo", "Lenovo"},
	{"lg electronics", "LG"},
	{"lg innotek", "LG Innotek"},
	{"linksys", "Linksys"},
	{"lite-on", "Lite-On"},
	{"liteon", "Lite-On"},
	{"logitech", "Logitech"},
	{"lumi united", "Aqara"},
	{"mediatek", "MediaTek"},
	{"mellanox", "NVIDIA Mellanox"},
	{"micro-star", "MSI"},
	{"microsoft", "Microsoft"},
	{"murata manu", "Murata"},
	{"nanoleaf", "Nanoleaf"},
	{"nest labs", "Google Nest"},
	{"netgear", "NETGEAR"},
	{"nintendo", "Nintendo"},
	{"nokia", "Nokia"},
	{"nvidia", "NVIDIA"},
	{"oneplus", "OnePlus"},
	{"oppo", "OPPO"},
	{"palo alto networks", "Palo Alto Networks"},
	{"panasonic", "Panasonic"},
	{"parallels", "Parallels"},
	{"philips lighting", "Philips Hue"},
	{"proxmox", "Proxmox"},
	{"qnap", "QNAP"},
	{"icp electronics", "QNAP"},
	{"qualcomm", "Qualcomm"},
	{"quanta computer", "Quanta"},
	{"raspberry pi", "Raspberry Pi"},
	{"realme", "realme"},
	{"realtek", "Realtek"},
	{"reolink", "Reolink"},
	{"ring llc", "Ring"},
	{"roku, inc", "Roku"},
	{"routerboard", "MikroTik"},
	{"ruckus", "Ruckus"},
	{"ruijie", "Ruijie"},
	{"sagemcom", "Sagemcom"},
	{"samsung", "Samsung"},
	{"seiko epson", "Epson"},
	{"shelly", "Shelly"},
	{"shenzhen tuozhu", "Bambu Lab"},
	{"signify", "Philips Hue"},
	{"silicon lab", "Silicon Labs"},
	{"sonos,", "Sonos"},
	{"sonos inc", "Sonos"},
	{"sonos co", "Sonos"},
	{"sony interactive", "PlayStation"},
	{"sony computer", "PlayStation"},
	{"sony", "Sony"},
	{"super micro", "Supermicro"},
	{"synology", "Synology"},
	{"sharp corp", "Sharp"},
	{"tcl", "TCL"},
	{"tct mobile", "TCL"},
	{"tecno mobile", "TECNO"},
	{"tesla, inc", "Tesla"},
	{"tesla,inc", "Tesla"},
	{"tesla inc", "Tesla"},
	{"tp-link", "TP-Link"},
	{"tuya smart", "Tuya"},
	{"ubiquiti", "Ubiquiti"},
	{"valve corp", "Valve"},
	{"vantiva", "Vantiva"},
	{"vivo mobile", "vivo"},
	{"vmware", "VMware"},
	{"western digital", "Western Digital"},
	{"wistron", "Wistron"},
	{"wyze labs", "Wyze"},
	{"xiaomi", "Xiaomi"},
	{"zte corp", "ZTE"},
	{"zyxel", "Zyxel"},
}

// legal matches what ends a company's registered name without telling it
// from another: "Co.,Ltd", "GmbH", "(Shenzhen)", and words like "Technology"
// that most of them carry.
var legal = regexp.MustCompile(`(?i)(?:[\s,.，]+(?:incorporated|inc|corporation|corporate|corp|company|co|private|limited|ltd|ltda|llc|llp|lp|plc|pte|pty|gmbh|mbh|ag|kg|se|sa|s\.a|sas|s\.a\.s|srl|s\.r\.l|spa|s\.p\.a|sl|s\.l|bv|b\.v|nv|n\.v|ab|as|a/s|aps|oy|oyj|kk|k\.k|sro|s\.r\.o|d\.o\.o|sp\. ?z ?o\.?o|technologies|technology|tech|electronics|semiconductor|semiconductors|communications|systems|and|&)|\s*[(（][^()（）]*[)）])$`)

const maxName = 28

// Shorten turns a registrant ("Intel Corporate", "ASUSTek COMPUTER INC.")
// into the name to show in a list of devices. It is "" for one that asked
// not to be named, and for the registry's own blocks.
func Shorten(raw string) string {
	s := strings.Join(strings.Fields(strings.ReplaceAll(raw, "\u200b", "")), " ")
	low := strings.ToLower(s)
	if low == "" || low == "private" || low == "ieee registration authority" {
		return ""
	}
	for _, b := range brands {
		if hasWord(low, b.match) {
			return b.name
		}
	}
	s = calm(trim(s))
	if r := []rune(s); len(r) > maxName {
		cut := string(r[:maxName+1])
		if i := strings.LastIndexByte(cut, ' '); i > 7 {
			s = trim(cut[:i])
		} else {
			s = string(r[:maxName])
		}
	}
	return s
}

func trim(s string) string {
	for {
		s = strings.TrimRight(s, ".,， -&(")
		cut := legal.FindStringIndex(s)
		if cut == nil || cut[0] < 2 {
			return s
		}
		s = s[:cut[0]]
	}
}

// hasWord says whether s has w at the start of a word.
func hasWord(s, w string) bool {
	for from := 0; ; {
		i := strings.Index(s[from:], w)
		if i < 0 {
			return false
		}
		i += from
		if i == 0 || !isWord(s[i-1]) {
			// Short ones have to be the whole word: "amd" is not in "Amdocs".
			if end := i + len(w); len(w) > 4 || end == len(s) || !isWord(s[end]) {
				return true
			}
		}
		from = i + 1
	}
}

func isWord(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b >= 0x80
}

// calm sets a name of several words written in capitals in normal case. A
// single word is left alone, as it may be an abbreviation, and so are words
// of up to three letters.
func calm(s string) string {
	if !strings.Contains(s, " ") || strings.IndexFunc(s, unicode.IsLower) >= 0 {
		return s
	}
	words := strings.Split(s, " ")
	for i, w := range words {
		if r := []rune(w); len(r) > 3 && strings.IndexFunc(w, func(r rune) bool { return !unicode.IsLetter(r) }) < 0 {
			words[i] = string(r[0]) + strings.ToLower(string(r[1:]))
		}
	}
	return strings.Join(words, " ")
}
