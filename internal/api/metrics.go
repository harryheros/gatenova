package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type metricsStatus struct {
	System struct {
		Hostname     string  `json:"hostname"`
		Version      string  `json:"version"`
		UptimeSec    float64 `json:"uptime_sec"`
		CPUPct       float64 `json:"cpu_pct"`
		MemUsed      float64 `json:"mem_used"`
		MemTotal     float64 `json:"mem_total"`
		Conntrack    float64 `json:"conntrack"`
		ConntrackMax float64 `json:"conntrack_max"`
		TempC        float64 `json:"temp_c"`
	} `json:"system"`
	Health struct {
		Level string `json:"level"`
	} `json:"health"`
	Devices struct {
		Online int `json:"online"`
		Total  int `json:"total"`
	} `json:"devices"`
	Firewall struct {
		Rules   int   `json:"rules"`
		Blocked int64 `json:"blocked"`
	} `json:"firewall"`
	WANs []struct {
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
	} `json:"wans"`
}

type metricsWG struct {
	Enabled bool `json:"enabled"`
	Peers   []struct {
		PublicKey string `json:"public_key"`
		Handshake int64  `json:"handshake"`
		Rx        int64  `json:"rx"`
		Tx        int64  `json:"tx"`
	} `json:"peers"`
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	var st metricsStatus
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://agent/v1/status", nil)
	resp, err := s.agent.Do(req)
	if err != nil {
		http.Error(w, "agent unreachable", http.StatusBadGateway)
		return
	}
	err = json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if err != nil {
		http.Error(w, "failed to read router status", http.StatusBadGateway)
		return
	}

	var wg metricsWG
	if wreq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://agent/v1/wireguard", nil); err == nil {
		if wresp, err := s.agent.Do(wreq); err == nil {
			_ = json.NewDecoder(wresp.Body).Decode(&wg)
			wresp.Body.Close()
		}
	}

	out := formatPrometheusMetrics(&st, &wg, s.certs.info(), time.Now())
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(out))
}

func formatPrometheusMetrics(st *metricsStatus, wg *metricsWG, cert CertInfo, now time.Time) string {
	var b strings.Builder
	b.WriteString("# HELP gatenova_info GateNova system metadata.\n# TYPE gatenova_info gauge\n")
	fmt.Fprintf(&b, "gatenova_info{hostname=%q,version=%q} 1\n", promEscape(st.System.Hostname), promEscape(st.System.Version))

	b.WriteString("# HELP gatenova_uptime_seconds System uptime in seconds.\n# TYPE gatenova_uptime_seconds gauge\n")
	fmt.Fprintf(&b, "gatenova_uptime_seconds %.0f\n", st.System.UptimeSec)

	b.WriteString("# HELP gatenova_cpu_percent Current CPU utilization percentage.\n# TYPE gatenova_cpu_percent gauge\n")
	fmt.Fprintf(&b, "gatenova_cpu_percent %.2f\n", st.System.CPUPct)

	b.WriteString("# HELP gatenova_memory_used_bytes Used system memory in bytes.\n# TYPE gatenova_memory_used_bytes gauge\n")
	fmt.Fprintf(&b, "gatenova_memory_used_bytes %.0f\n", st.System.MemUsed)
	b.WriteString("# HELP gatenova_memory_total_bytes Total system memory in bytes.\n# TYPE gatenova_memory_total_bytes gauge\n")
	fmt.Fprintf(&b, "gatenova_memory_total_bytes %.0f\n", st.System.MemTotal)

	b.WriteString("# HELP gatenova_conntrack_entries Active connection tracking entries.\n# TYPE gatenova_conntrack_entries gauge\n")
	fmt.Fprintf(&b, "gatenova_conntrack_entries %.0f\n", st.System.Conntrack)
	b.WriteString("# HELP gatenova_conntrack_max Maximum connection tracking entries.\n# TYPE gatenova_conntrack_max gauge\n")
	fmt.Fprintf(&b, "gatenova_conntrack_max %.0f\n", st.System.ConntrackMax)

	if st.System.TempC > 0 {
		b.WriteString("# HELP gatenova_temperature_celsius System temperature in degrees Celsius.\n# TYPE gatenova_temperature_celsius gauge\n")
		fmt.Fprintf(&b, "gatenova_temperature_celsius %.1f\n", st.System.TempC)
	}

	hl := 0
	switch st.Health.Level {
	case "warning":
		hl = 1
	case "critical":
		hl = 2
	}
	b.WriteString("# HELP gatenova_health_status Overall health status (0=healthy, 1=warning, 2=critical).\n# TYPE gatenova_health_status gauge\n")
	fmt.Fprintf(&b, "gatenova_health_status %d\n", hl)

	b.WriteString("# HELP gatenova_devices_online Online LAN devices.\n# TYPE gatenova_devices_online gauge\n")
	fmt.Fprintf(&b, "gatenova_devices_online %d\n", st.Devices.Online)
	b.WriteString("# HELP gatenova_devices_total Known LAN devices.\n# TYPE gatenova_devices_total gauge\n")
	fmt.Fprintf(&b, "gatenova_devices_total %d\n", st.Devices.Total)

	b.WriteString("# HELP gatenova_firewall_rules Active firewall rules.\n# TYPE gatenova_firewall_rules gauge\n")
	fmt.Fprintf(&b, "gatenova_firewall_rules %d\n", st.Firewall.Rules)
	b.WriteString("# HELP gatenova_firewall_blocked_total Packets dropped by firewall rules.\n# TYPE gatenova_firewall_blocked_total counter\n")
	fmt.Fprintf(&b, "gatenova_firewall_blocked_total %d\n", st.Firewall.Blocked)

	if len(st.WANs) > 0 {
		b.WriteString("# HELP gatenova_wan_up Whether the WAN link is healthy (1=up, 0=down).\n# TYPE gatenova_wan_up gauge\n")
		b.WriteString("# HELP gatenova_wan_active Whether the WAN link is currently active (1=active, 0=standby).\n# TYPE gatenova_wan_active gauge\n")
		b.WriteString("# HELP gatenova_wan_latency_ms WAN probe latency in milliseconds.\n# TYPE gatenova_wan_latency_ms gauge\n")
		b.WriteString("# HELP gatenova_wan_jitter_ms WAN probe jitter in milliseconds.\n# TYPE gatenova_wan_jitter_ms gauge\n")
		b.WriteString("# HELP gatenova_wan_loss_percent WAN probe packet loss percentage.\n# TYPE gatenova_wan_loss_percent gauge\n")
		b.WriteString("# HELP gatenova_wan_rx_bps WAN receive throughput in bits per second.\n# TYPE gatenova_wan_rx_bps gauge\n")
		b.WriteString("# HELP gatenova_wan_tx_bps WAN transmit throughput in bits per second.\n# TYPE gatenova_wan_tx_bps gauge\n")
		for _, wn := range st.WANs {
			lbl := fmt.Sprintf(`wan=%q,name=%q,type=%q`, promEscape(wn.ID), promEscape(wn.Name), promEscape(wn.Type))
			up, act := 0, 0
			if wn.State == "up" {
				up = 1
			}
			if wn.Active {
				act = 1
			}
			fmt.Fprintf(&b, "gatenova_wan_up{%s} %d\n", lbl, up)
			fmt.Fprintf(&b, "gatenova_wan_active{%s} %d\n", lbl, act)
			fmt.Fprintf(&b, "gatenova_wan_latency_ms{%s} %.2f\n", lbl, wn.LatencyMs)
			fmt.Fprintf(&b, "gatenova_wan_jitter_ms{%s} %.2f\n", lbl, wn.JitterMs)
			fmt.Fprintf(&b, "gatenova_wan_loss_percent{%s} %.2f\n", lbl, wn.LossPct)
			fmt.Fprintf(&b, "gatenova_wan_rx_bps{%s} %.0f\n", lbl, wn.RxBps)
			fmt.Fprintf(&b, "gatenova_wan_tx_bps{%s} %.0f\n", lbl, wn.TxBps)
		}
	}

	if wg != nil && wg.Enabled && len(wg.Peers) > 0 {
		b.WriteString("# HELP gatenova_wireguard_peer_rx_bytes WireGuard bytes received from peer.\n# TYPE gatenova_wireguard_peer_rx_bytes counter\n")
		b.WriteString("# HELP gatenova_wireguard_peer_tx_bytes WireGuard bytes sent to peer.\n# TYPE gatenova_wireguard_peer_tx_bytes counter\n")
		b.WriteString("# HELP gatenova_wireguard_peer_last_handshake_seconds Unix timestamp of last WireGuard handshake.\n# TYPE gatenova_wireguard_peer_last_handshake_seconds gauge\n")
		for _, p := range wg.Peers {
			lbl := fmt.Sprintf(`public_key=%q`, promEscape(p.PublicKey))
			fmt.Fprintf(&b, "gatenova_wireguard_peer_rx_bytes{%s} %d\n", lbl, p.Rx)
			fmt.Fprintf(&b, "gatenova_wireguard_peer_tx_bytes{%s} %d\n", lbl, p.Tx)
			fmt.Fprintf(&b, "gatenova_wireguard_peer_last_handshake_seconds{%s} %d\n", lbl, p.Handshake)
		}
	}

	if !cert.NotAfter.IsZero() {
		b.WriteString("# HELP gatenova_tls_cert_expiry_seconds Seconds until the active HTTPS certificate expires.\n# TYPE gatenova_tls_cert_expiry_seconds gauge\n")
		fmt.Fprintf(&b, "gatenova_tls_cert_expiry_seconds %.0f\n", cert.NotAfter.Sub(now).Seconds())
	}
	return b.String()
}

func promEscape(s string) string {
	return strings.NewReplacer("\r", "", "\n", " ").Replace(s)
}
