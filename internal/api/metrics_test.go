package api

import (
	"strings"
	"testing"
	"time"
)

func TestFormatPrometheusMetrics(t *testing.T) {
	var st metricsStatus
	st.System.Hostname = "edge-gw"
	st.System.Version = "1.2.0"
	st.System.UptimeSec = 3600
	st.System.CPUPct = 12.5
	st.System.MemUsed = 256 << 20
	st.System.MemTotal = 2048 << 20
	st.System.Conntrack = 420
	st.System.ConntrackMax = 65536
	st.System.TempC = 44.5
	st.Health.Level = "warning"
	st.Devices.Online = 14
	st.Devices.Total = 28
	st.Firewall.Rules = 9
	st.Firewall.Blocked = 1234
	st.WANs = append(st.WANs, struct {
		ID        string  `json:"id"`
		Name      string  `json:"name"`
		Type      string  `json:"type"`
		State     string  `json:"state"`
		Active    bool    `json:"active"`
		LatencyMs float64 `json:"latency_ms"`
		JitterMs  float64 `json:"jitter_ms"`
		LossPct   float64 `json:"loss_pct"`
		RxBps     float64 `json:"rx_bps"`
		TxBps     float64 `json:"tx_bps"`
	}{ID: "wan1", Name: "Fiber", Type: "dhcp", State: "up", Active: true, LatencyMs: 4.2, JitterMs: 0.4, LossPct: 0, RxBps: 1000000, TxBps: 500000})

	now := time.Unix(1_700_000_000, 0).UTC()
	cert := CertInfo{NotAfter: now.Add(48 * time.Hour)}
	out := formatPrometheusMetrics(&st, nil, cert, now)
	for _, want := range []string{
		`gatenova_info{hostname="edge-gw",version="1.2.0"} 1`,
		`gatenova_health_status 1`,
		`gatenova_wan_up{wan="wan1",name="Fiber",type="dhcp"} 1`,
		`gatenova_wan_latency_ms{wan="wan1",name="Fiber",type="dhcp"} 4.20`,
		`gatenova_firewall_blocked_total 1234`,
		`gatenova_tls_cert_expiry_seconds 172800`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics missing %q:\n%s", want, out)
		}
	}
}
