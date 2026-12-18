package agent

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"gatenova/internal/config"
)

func TestFormatSyslog(t *testing.T) {
	line := `{"__REALTIME_TIMESTAMP":"1765533720123456","PRIORITY":"4","SYSLOG_FACILITY":"0","SYSLOG_IDENTIFIER":"kernel","MESSAGE":"gn:r1 IN=br-lan OUT=enp1s0"}`
	got, ok := formatSyslog([]byte(line), "edge", false)
	want := "<4>1 2025-12-12T10:02:00.123456Z edge kernel - - - gn:r1 IN=br-lan OUT=enp1s0"
	if !ok || string(got) != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	// TCP uses octet counting; messages given as byte arrays are decoded.
	line = `{"__REALTIME_TIMESTAMP":"1765533720000000","PRIORITY":"6","SYSLOG_IDENTIFIER":"novad","_PID":"42","MESSAGE":[104,105]}`
	got, _ = formatSyslog([]byte(line), "edge", true)
	if !strings.HasSuffix(string(got), "<14>1 2025-12-12T10:02:00Z edge novad 42 - - hi") || !strings.HasPrefix(string(got), "47 ") {
		t.Errorf("tcp: %q", got)
	}
	if _, ok := formatSyslog([]byte("not json"), "edge", false); ok {
		t.Error("garbage formatted")
	}
}

func TestForwardSyslogUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	host, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src := strings.NewReader(`{"__REALTIME_TIMESTAMP":"1765533720000000","PRIORITY":"6","SYSLOG_IDENTIFIER":"dnsmasq","MESSAGE":"started"}` + "\n")
	go forwardSyslog(ctx, config.Syslog{Enabled: true, Server: host, Port: atoiOr(port, 0), Protocol: "udp"}, "edge", src)
	buf := make([]byte, 512)
	pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "edge dnsmasq - - - started") {
		t.Fatalf("got %q, %v", buf[:n], err)
	}
}
