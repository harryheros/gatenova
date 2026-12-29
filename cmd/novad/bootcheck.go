package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"time"

	"gatenova/internal/agent"
	"gatenova/internal/config"
	"gatenova/internal/gen"
)

// runBootCheck verifies that GateNova's control plane and local DNS resolver
// are up and answering directly on the first management LAN over both UDP and
// TCP (without touching libc, systemd-resolved, or the WAN). Returning non-zero
// prevents systemd-boot from blessing an A/B update slot.
func runBootCheck(args []string) error {
	fs := flag.NewFlagSet("boot-check", flag.ExitOnError)
	sock := fs.String("socket", defaultSock, "agent socket path")
	cfgPath := fs.String("config", agent.RunningPath, "running config path")
	timeout := fs.Duration("timeout", 120*time.Second, "maximum wait for services and DNS")
	dnsOnly := fs.Bool("dns-only", false, "only run the direct UDP and TCP DNS probes")
	addrOverride := fs.String("addr", "", "override DNS server host:port to probe")
	name := fs.String("name", gen.DNSBootCheckName, "local DNS name to query")
	expect := fs.String("expect", gen.DNSBootCheckAddr, "expected IPv4 A record")
	_ = fs.Parse(args)

	deadline := time.Now().Add(*timeout)
	var lastErr error
	for {
		err := bootCheckOnce(*sock, *cfgPath, *addrOverride, *name, *expect, *dnsOnly)
		if err == nil {
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return fmt.Errorf("boot check failed: %w", lastErr)
		}
		time.Sleep(time.Second)
	}
}

func bootCheckOnce(sock, cfgPath, addrOverride, name, expect string, dnsOnly bool) error {
	if !dnsOnly {
		fi, err := os.Stat(sock)
		if err != nil || fi.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("agent socket %s not ready", sock)
		}
		for _, unit := range []string{"gatenova-agent.service", "gatenova-api.service", "gatenova-dnsnova.service"} {
			if err := exec.Command("systemctl", "-q", "is-active", unit).Run(); err != nil {
				return fmt.Errorf("service %s is not active", unit)
			}
		}
	}

	target := addrOverride
	if target == "" {
		target = bootCheckDNSAddr(cfgPath)
	}

	for _, proto := range []string{"udp", "tcp"} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := agent.ProbeLocalDNS(ctx, proto, target, name, expect)
		cancel()
		if err != nil {
			return fmt.Errorf("local DNS %s probe to %s failed: %w", proto, target, err)
		}
	}
	return nil
}

// bootCheckDNSAddr chooses the first management-allowed LAN's IPv4 address
// from config.json that is actually present on a local interface and not
// local-isolated, falling back to 127.0.0.1:53 (e.g. on single-NIC placeholder
// boots where the LAN NIC is absent).
func bootCheckDNSAddr(cfgPath string) string {
	c, err := config.Load(cfgPath)
	if err != nil {
		return "127.0.0.1:53"
	}
	return selectBootCheckDNSAddr(c, localHostAddrs())
}

func localHostAddrs() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if addr, ok := netip.AddrFromSlice(ipn.IP); ok {
				out[addr.Unmap()] = true
			}
		}
	}
	return out
}

func lanIsLocalIsolated(c *config.Config, lanID string) bool {
	for _, g := range c.DNS.Groups {
		if g.LAN == lanID && g.IsolateLocal {
			return true
		}
	}
	return false
}

func selectBootCheckDNSAddr(c *config.Config, local map[netip.Addr]bool) string {
	if c == nil || len(c.LANs) == 0 {
		return "127.0.0.1:53"
	}
	allow := c.Management.AllowLANs
	eligible := func(l *config.LAN, requireLocal bool) (string, bool) {
		if lanIsLocalIsolated(c, l.ID) {
			return "", false
		}
		p, err := netip.ParsePrefix(l.Address)
		if err != nil || !p.Addr().Is4() {
			return "", false
		}
		if requireLocal && len(local) > 0 && !local[p.Addr().Unmap()] {
			return "", false
		}
		return net.JoinHostPort(p.Addr().String(), "53"), true
	}
	for i := range c.LANs {
		l := &c.LANs[i]
		if len(allow) == 0 || slices.Contains(allow, l.ID) {
			if addr, ok := eligible(l, true); ok {
				return addr
			}
		}
	}
	for i := range c.LANs {
		if addr, ok := eligible(&c.LANs[i], true); ok {
			return addr
		}
	}
	return "127.0.0.1:53"
}

func firstMgmtLANAddr(c *config.Config) string {
	return selectBootCheckDNSAddr(c, nil)
}
