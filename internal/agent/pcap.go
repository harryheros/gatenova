package agent

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const (
	pcapLinkEthernet = 1
	pcapLinkRawIP    = 101
	maxCaptureSecs   = 30
	maxCapturePkts   = 2000
	maxCaptureBytes  = 8 << 20
)

// CaptureRequest describes a bounded packet capture on one configured interface.
type CaptureRequest struct {
	Interface string `json:"interface"`
	Protocol  string `json:"protocol"` // "", "any", "tcp", "udp", "icmp"
	Host      string `json:"host"`     // optional IPv4/IPv6 filter
	Port      int    `json:"port"`     // optional TCP/UDP port (0 = any)
	Seconds   int    `json:"seconds"`  // 1..30 (default 5)
	Limit     int    `json:"limit"`    // 1..2000 (default 200)
}

// CapturePacket is one human-readable packet summary row for the UI.
type CapturePacket struct {
	Time   string `json:"time"`
	Proto  string `json:"proto"`
	Src    string `json:"src"`
	Dst    string `json:"dst"`
	Length int    `json:"length"`
	Info   string `json:"info,omitempty"`
}

// CaptureResult holds the summary rows and base64-encoded standard libpcap file.
type CaptureResult struct {
	Interface string          `json:"interface"`
	Count     int             `json:"count"`
	Truncated bool            `json:"truncated,omitempty"`
	Filename  string          `json:"filename"`
	PCAP      string          `json:"pcap"` // base64-encoded .pcap bytes
	Packets   []CapturePacket `json:"packets"`
}

type rawPacket struct {
	ts   time.Time
	data []byte
}

type parsedPkt struct {
	proto string
	srcIP netip.Addr
	dstIP netip.Addr
	sport uint16
	dport uint16
	info  string
}

func (a *Agent) Capture(req CaptureRequest) (*CaptureResult, error) {
	a.mu.Lock()
	cfg := a.running.Clone()
	a.mu.Unlock()

	if !a.captureMu.TryLock() {
		return nil, errors.New("Another packet capture is already running.")
	}
	defer a.captureMu.Unlock()

	allowedIfs := map[string]bool{}
	for i := range cfg.WANs {
		allowedIfs[cfg.WANs[i].IfName()] = true
	}
	for i := range cfg.LANs {
		allowedIfs[cfg.LANs[i].IfName()] = true
	}
	if cfg.WireGuard.Enabled {
		allowedIfs["wg0"] = true
	}
	if req.Interface == "" || !allowedIfs[req.Interface] {
		return nil, errors.New("Choose one of the router's configured interfaces.")
	}
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto == "" {
		proto = "any"
	}
	switch proto {
	case "any", "tcp", "udp", "icmp":
	default:
		return nil, errors.New("Protocol must be any, TCP, UDP, or ICMP.")
	}
	var hostFilter netip.Addr
	if h := strings.TrimSpace(req.Host); h != "" {
		addr, err := netip.ParseAddr(h)
		if err != nil || addr.Zone() != "" {
			return nil, errors.New("Host filter must be a valid IPv4 or IPv6 address.")
		}
		hostFilter = addr.Unmap()
	}
	if req.Port < 0 || req.Port > 65535 {
		return nil, errors.New("Port must be between 1 and 65535.")
	}
	if req.Seconds < 1 {
		req.Seconds = 5
	}
	if req.Seconds > maxCaptureSecs {
		req.Seconds = maxCaptureSecs
	}
	if req.Limit < 1 {
		req.Limit = 200
	}
	if req.Limit > maxCapturePkts {
		req.Limit = maxCapturePkts
	}

	var (
		raws      []rawPacket
		linkType  uint32 = pcapLinkEthernet
		truncated bool
		err       error
	)
	if a.sys.DryRun() {
		raws = demoRawPackets(proto, hostFilter, req.Port)
	} else {
		raws, linkType, truncated, err = captureInterface(req.Interface, proto, hostFilter, req.Port, time.Duration(req.Seconds)*time.Second, req.Limit)
		if err != nil {
			return nil, err
		}
	}

	isL3 := linkType == pcapLinkRawIP
	rows := make([]CapturePacket, 0, len(raws))
	for _, rp := range raws {
		p := parsePacket(rp.data, isL3)
		src := formatPktAddr(p.srcIP, p.sport)
		dst := formatPktAddr(p.dstIP, p.dport)
		rows = append(rows, CapturePacket{
			Time:   rp.ts.UTC().Format("15:04:05.000"),
			Proto:  p.proto,
			Src:    src,
			Dst:    dst,
			Length: len(rp.data),
			Info:   p.info,
		})
	}
	pcapBytes := encodePCAP(linkType, raws)
	name := fmt.Sprintf("gatenova-%s-%s.pcap", strings.ReplaceAll(req.Interface, ".", "-"), time.Now().Format("20060102-150405"))
	return &CaptureResult{
		Interface: req.Interface,
		Count:     len(rows),
		Truncated: truncated,
		Filename:  name,
		PCAP:      base64.StdEncoding.EncodeToString(pcapBytes),
		Packets:   rows,
	}, nil
}

func formatPktAddr(ip netip.Addr, port uint16) string {
	if !ip.IsValid() {
		return "—"
	}
	if port == 0 {
		return ip.String()
	}
	if ip.Is6() {
		return fmt.Sprintf("[%s]:%d", ip.String(), port)
	}
	return fmt.Sprintf("%s:%d", ip.String(), port)
}

func matchesCaptureFilter(p parsedPkt, proto string, host netip.Addr, port int) bool {
	if proto != "any" {
		switch proto {
		case "tcp":
			if p.proto != "TCP" {
				return false
			}
		case "udp":
			if p.proto != "UDP" {
				return false
			}
		case "icmp":
			if p.proto != "ICMP" && p.proto != "ICMPv6" {
				return false
			}
		}
	}
	if host.IsValid() && p.srcIP != host && p.dstIP != host {
		return false
	}
	if port > 0 && int(p.sport) != port && int(p.dport) != port {
		return false
	}
	return true
}

func parsePacket(b []byte, isL3 bool) parsedPkt {
	var p parsedPkt
	off := 0
	var ethType uint16
	if !isL3 {
		if len(b) < 14 {
			p.proto = "RAW"
			return p
		}
		ethType = binary.BigEndian.Uint16(b[12:14])
		off = 14
		// Unwrap 802.1Q / 802.1ad VLAN tags.
		for (ethType == 0x8100 || ethType == 0x88a8) && off+4 <= len(b) {
			ethType = binary.BigEndian.Uint16(b[off+2 : off+4])
			off += 4
		}
		if ethType == 0x0806 {
			p.proto = "ARP"
			return p
		}
	} else {
		if len(b) < 1 {
			p.proto = "RAW"
			return p
		}
		switch b[0] >> 4 {
		case 4:
			ethType = 0x0800
		case 6:
			ethType = 0x86dd
		}
	}

	var l4Proto byte
	switch ethType {
	case 0x0800: // IPv4
		if off+20 > len(b) {
			p.proto = "IPv4"
			return p
		}
		ihl := int(b[off]&0x0f) * 4
		if ihl < 20 || off+ihl > len(b) {
			p.proto = "IPv4"
			return p
		}
		l4Proto = b[off+9]
		p.srcIP = netip.AddrFrom4([4]byte(b[off+12 : off+16]))
		p.dstIP = netip.AddrFrom4([4]byte(b[off+16 : off+20]))
		off += ihl
	case 0x86dd: // IPv6
		if off+40 > len(b) {
			p.proto = "IPv6"
			return p
		}
		l4Proto = b[off+6]
		p.srcIP = netip.AddrFrom16([16]byte(b[off+8 : off+24]))
		p.dstIP = netip.AddrFrom16([16]byte(b[off+24 : off+40]))
		off += 40
	default:
		p.proto = fmt.Sprintf("0x%04x", ethType)
		return p
	}

	switch l4Proto {
	case 6: // TCP
		p.proto = "TCP"
		if off+14 <= len(b) {
			p.sport = binary.BigEndian.Uint16(b[off : off+2])
			p.dport = binary.BigEndian.Uint16(b[off+2 : off+4])
			flags := b[off+13]
			var fl []string
			if flags&0x02 != 0 {
				fl = append(fl, "SYN")
			}
			if flags&0x10 != 0 {
				fl = append(fl, "ACK")
			}
			if flags&0x01 != 0 {
				fl = append(fl, "FIN")
			}
			if flags&0x04 != 0 {
				fl = append(fl, "RST")
			}
			if flags&0x08 != 0 {
				fl = append(fl, "PSH")
			}
			p.info = strings.Join(fl, ",")
		}
	case 17: // UDP
		p.proto = "UDP"
		if off+8 <= len(b) {
			p.sport = binary.BigEndian.Uint16(b[off : off+2])
			p.dport = binary.BigEndian.Uint16(b[off+2 : off+4])
			p.info = fmt.Sprintf("len=%d", binary.BigEndian.Uint16(b[off+4:off+6]))
		}
	case 1:
		p.proto = "ICMP"
		if off+2 <= len(b) {
			p.info = fmt.Sprintf("type=%d code=%d", b[off], b[off+1])
		}
	case 58:
		p.proto = "ICMPv6"
		if off+2 <= len(b) {
			p.info = fmt.Sprintf("type=%d code=%d", b[off], b[off+1])
		}
	default:
		p.proto = fmt.Sprintf("IP/%d", l4Proto)
	}
	return p
}

// encodePCAP writes a standard libpcap v2.4 little-endian capture file.
func encodePCAP(linkType uint32, pkts []rawPacket) []byte {
	var buf bytes.Buffer
	// 24-byte global header: magic, major=2, minor=4, thiszone=0, sigfigs=0, snaplen=65535, network=linkType
	_ = binary.Write(&buf, binary.LittleEndian, struct {
		Magic    uint32
		Major    uint16
		Minor    uint16
		ThisZone int32
		SigFigs  uint32
		SnapLen  uint32
		Network  uint32
	}{0xa1b2c3d4, 2, 4, 0, 0, 65535, linkType})
	for _, p := range pkts {
		_ = binary.Write(&buf, binary.LittleEndian, struct {
			Sec     uint32
			Usec    uint32
			InclLen uint32
			OrigLen uint32
		}{
			Sec:     uint32(p.ts.Unix()),
			Usec:    uint32(p.ts.Nanosecond() / 1000),
			InclLen: uint32(len(p.data)),
			OrigLen: uint32(len(p.data)),
		})
		buf.Write(p.data)
	}
	return buf.Bytes()
}

func demoRawPackets(proto string, host netip.Addr, port int) []rawPacket {
	makeEthIPv4 := func(l4 byte, src, dst [4]byte, payload []byte) []byte {
		eth := []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00}
		tot := uint16(20 + len(payload))
		ip := make([]byte, 20)
		ip[0], ip[2], ip[3], ip[8], ip[9] = 0x45, byte(tot>>8), byte(tot), 64, l4
		copy(ip[12:16], src[:])
		copy(ip[16:20], dst[:])
		return append(append(eth, ip...), payload...)
	}
	tcpSeg := func(sp, dp uint16, flags byte) []byte {
		b := make([]byte, 20)
		binary.BigEndian.PutUint16(b[0:2], sp)
		binary.BigEndian.PutUint16(b[2:4], dp)
		b[12], b[13] = 0x50, flags
		return b
	}
	udpSeg := func(sp, dp uint16) []byte {
		b := make([]byte, 12)
		binary.BigEndian.PutUint16(b[0:2], sp)
		binary.BigEndian.PutUint16(b[2:4], dp)
		binary.BigEndian.PutUint16(b[4:6], 12)
		return b
	}
	now := time.Now()
	all := []rawPacket{
		{ts: now, data: makeEthIPv4(6, [4]byte{192, 168, 1, 103}, [4]byte{1, 1, 1, 1}, tcpSeg(52344, 443, 0x02))},
		{ts: now.Add(4 * time.Millisecond), data: makeEthIPv4(6, [4]byte{1, 1, 1, 1}, [4]byte{192, 168, 1, 103}, tcpSeg(443, 52344, 0x12))},
		{ts: now.Add(9 * time.Millisecond), data: makeEthIPv4(17, [4]byte{192, 168, 1, 103}, [4]byte{192, 168, 1, 1}, udpSeg(54120, 53))},
		{ts: now.Add(15 * time.Millisecond), data: makeEthIPv4(1, [4]byte{192, 168, 1, 103}, [4]byte{8, 8, 8, 8}, []byte{8, 0, 0, 0, 0, 1, 0, 1})},
	}
	var out []rawPacket
	for _, rp := range all {
		if matchesCaptureFilter(parsePacket(rp.data, false), proto, host, port) {
			out = append(out, rp)
		}
	}
	return out
}
