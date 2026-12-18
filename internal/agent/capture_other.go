//go:build !linux

package agent

import (
	"errors"
	"net/netip"
	"time"
)

func captureInterface(ifname, proto string, host netip.Addr, port int, dur time.Duration, limit int) ([]rawPacket, uint32, bool, error) {
	return nil, 0, false, errors.New("live packet capture is only supported on Linux")
}
