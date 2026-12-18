package agent

import (
	"crypto/rand"
	"encoding/binary"
	"log/slog"
	"net"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// DetectWAN finds the port that a DHCP server answers on: that is where the
// modem is. Every port with a cable gets a DHCPDISCOVER at the same time;
// the first one to receive an offer wins. If none answers (PPPoE or
// static ISPs), the first port with a cable is used, then simply the first
// port.
func DetectWAN(nics []NIC) string {
	if len(nics) == 0 {
		return ""
	}
	for _, n := range nics {
		_ = exec.Command("ip", "link", "set", "dev", n.Name, "up").Run()
	}
	time.Sleep(4 * time.Second) // let links negotiate

	var (
		mu     sync.Mutex
		winner string
		wg     sync.WaitGroup
	)
	for _, n := range nics {
		if readTrim("/sys/class/net/"+n.Name+"/carrier") != "1" {
			continue
		}
		wg.Add(1)
		go func(n NIC) {
			defer wg.Done()
			if dhcpAnswers(n, 6*time.Second) {
				mu.Lock()
				if winner == "" {
					winner = n.Name
				}
				mu.Unlock()
			}
		}(n)
	}
	wg.Wait()
	if winner != "" {
		slog.Info("WAN detected by DHCP", "nic", winner)
		return winner
	}
	for _, n := range nics {
		if readTrim("/sys/class/net/"+n.Name+"/carrier") == "1" {
			return n.Name
		}
	}
	return nics[0].Name
}

// dhcpAnswers sends DHCPDISCOVER out of one interface and waits for any
// DHCPOFFER with our transaction id.
func dhcpAnswers(n NIC, timeout time.Duration) bool {
	mac, err := net.ParseMAC(n.MAC)
	if err != nil {
		return false
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	if err := syscall.BindToDevice(fd, n.Name); err != nil {
		return false
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: 68}); err != nil {
		return false
	}
	tv := syscall.NsecToTimeval(int64(500 * time.Millisecond))
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	var xid [4]byte
	_, _ = rand.Read(xid[:])
	pkt := make([]byte, 240, 300)
	pkt[0], pkt[1], pkt[2] = 1, 1, 6 // BOOTREQUEST, Ethernet, hlen
	copy(pkt[4:8], xid[:])
	binary.BigEndian.PutUint16(pkt[10:12], 0x8000) // broadcast reply
	copy(pkt[28:34], mac)
	copy(pkt[236:240], []byte{99, 130, 83, 99}) // magic cookie
	pkt = append(pkt, 53, 1, 1)                 // DHCPDISCOVER
	pkt = append(pkt, 55, 3, 1, 3, 6)           // ask for mask, router, dns
	pkt = append(pkt, 255)

	dst := &syscall.SockaddrInet4{Port: 67, Addr: [4]byte{255, 255, 255, 255}}
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 1500)
	nextSend := time.Time{}
	for time.Now().Before(deadline) {
		if time.Now().After(nextSend) {
			_ = syscall.Sendto(fd, pkt, 0, dst)
			nextSend = time.Now().Add(2 * time.Second)
		}
		m, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil || m < 240 {
			continue
		}
		if buf[0] == 2 && string(buf[4:8]) == string(xid[:]) {
			return true
		}
	}
	return false
}
