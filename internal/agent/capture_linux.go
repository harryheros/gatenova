//go:build linux

package agent

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

func htons(v uint16) uint16 { return (v << 8) | (v >> 8) }

func captureInterface(ifname, proto string, host netip.Addr, port int, dur time.Duration, limit int) ([]rawPacket, uint32, bool, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, 0, false, err
	}
	isL3 := strings.HasPrefix(ifname, "ppp-") || ifname == "wg0" || len(ifi.HardwareAddr) == 0
	linkType := uint32(pcapLinkEthernet)
	if isL3 {
		linkType = pcapLinkRawIP
	}

	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return nil, 0, false, err
	}
	defer syscall.Close(fd)

	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_ALL),
		Ifindex:  ifi.Index,
	}); err != nil {
		return nil, 0, false, err
	}
	tv := syscall.Timeval{Usec: 200_000} // 200ms poll chunks so deadline is honored cleanly
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	deadline := time.Now().Add(dur)
	buf := make([]byte, 65535)
	var out []rawPacket
	totalBytes := 0
	truncated := false
	for time.Now().Before(deadline) && len(out) < limit {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			break
		}
		if n <= 0 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		if !matchesCaptureFilter(parsePacket(pkt, isL3), proto, host, port) {
			continue
		}
		if totalBytes+n > maxCaptureBytes {
			truncated = true
			break
		}
		totalBytes += n
		out = append(out, rawPacket{ts: time.Now(), data: pkt})
	}
	return out, linkType, truncated, nil
}
