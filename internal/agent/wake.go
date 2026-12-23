package agent

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"gatenova/internal/config"
)

// Wake-on-LAN. GateNova sends the magic packet on the device's own
// network, so a device can be woken from wherever the web interface is
// reachable, a WireGuard tunnel included, where the packet itself would
// never arrive. Nothing is kept and no setting changes.

// WakeRequest names the device to wake. LAN is the network to send on;
// empty for the one GateNova last saw the device on.
type WakeRequest struct {
	MAC string `json:"mac"`
	LAN string `json:"lan,omitempty"`
}

// magicPacket is six 0xff bytes, then the MAC address sixteen times.
func magicPacket(hw net.HardwareAddr) []byte {
	p := make([]byte, 0, 6+16*len(hw))
	p = append(p, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	for range 16 {
		p = append(p, hw...)
	}
	return p
}

// lanBroadcast is the broadcast address of a LAN's IPv4 network. A /31 or
// /32 has none of its own, and gets 255.255.255.255.
func lanBroadcast(cidr string) (netip.Addr, error) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || !p.Addr().Is4() {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv4 network", cidr)
	}
	if p.Bits() >= 31 {
		return netip.AddrFrom4([4]byte{255, 255, 255, 255}), nil
	}
	b := p.Masked().Addr().As4()
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])|(1<<(32-p.Bits())-1))
	return netip.AddrFrom4(b), nil
}

// WakeDevice sends the magic packet for req.MAC and returns the id of the
// LAN it went out on. It cannot tell whether the device woke up: that
// needs Wake-on-LAN turned on in the device itself.
func (a *Agent) WakeDevice(req WakeRequest, who string) (string, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(req.MAC))
	if err != nil || len(hw) != 6 {
		return "", errors.New("enter the device's MAC address")
	}
	if hw[0]&1 == 1 {
		return "", errors.New("a group MAC address belongs to no one device")
	}
	mac := hw.String()
	a.mu.Lock()
	cfg := a.running
	a.mu.Unlock()
	id := req.LAN
	if id == "" {
		for _, d := range Devices(a.sys, cfg) {
			if strings.EqualFold(d.MAC, mac) && d.LAN != "" {
				id = d.LAN
				break
			}
		}
		if id == "" {
			return "", errors.New("GateNova has not seen this device: choose the network it is on")
		}
	}
	var lan *config.LAN
	for i := range cfg.LANs {
		if cfg.LANs[i].ID == id {
			lan = &cfg.LANs[i]
		}
	}
	if lan == nil {
		return "", fmt.Errorf("no network %q", id)
	}
	bcast, err := lanBroadcast(lan.Address)
	if err != nil {
		return "", err
	}
	if err := a.wake(lan.IfName(), netip.AddrPortFrom(bcast, 9), magicPacket(hw)); err != nil {
		return "", fmt.Errorf("could not send the wake-up packet: %w", err)
	}
	by := ""
	if who != "" {
		by = " by " + who
	}
	a.events.Add(LevelInfo, "Wake-up sent to %s on %s%s", a.deviceName(cfg, mac), lan.Name, by)
	return lan.ID, nil
}

// sendWake broadcasts pkt from the interface ifname, three times, as UDP
// can lose one.
func sendWake(ifname string, dst netip.AddrPort, pkt []byte) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_UDP)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1); err != nil {
		return err
	}
	if err := syscall.BindToDevice(fd, ifname); err != nil {
		return err
	}
	to := &syscall.SockaddrInet4{Port: int(dst.Port()), Addr: dst.Addr().As4()}
	for range 3 {
		if err := syscall.Sendto(fd, pkt, 0, to); err != nil {
			return err
		}
	}
	return nil
}

// dryWake stands in for sendWake on a development machine.
func dryWake(ifname string, dst netip.AddrPort, pkt []byte) error {
	slog.Info("dry-run wake-on-lan", "interface", ifname, "to", dst, "bytes", len(pkt))
	return nil
}
