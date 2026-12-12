package main

import (
	"fmt"
	"net/http"
	"net/netip"
)

func metricsHandler(stats *Stats, monitor *SecurityMonitor, allowed []netip.Prefix) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !operationalAccessAllowed(r.RemoteAddr, allowed) {
			operationalDenied(w)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			monitor.RecordUnexpectedMethod(r.RemoteAddr, r.Method)
		}
		if !requireReadOnlyMethod(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		writeMetrics(w, stats.snapshot(), monitor.Inventory(), monitor.Summary())
	}
}

func writeMetrics(w http.ResponseWriter, stats StatsSnapshot, inventory CryptoInventory, summary ThreatSummary) {
	writeMetric(w, "pq_shield_http_requests_total", "counter", "Proxied HTTP requests observed.", float64(stats.Total))
	writeMetric(w, "pq_shield_pq_protected_requests_total", "counter", "Proxied requests that used hybrid key exchange.", float64(stats.PQ))
	writeMetric(w, "pq_shield_classical_only_requests_total", "counter", "Proxied requests that used classical key exchange.", float64(stats.Classical))
	writeMetric(w, "pq_shield_tls_connections_total", "counter", "Completed public TLS connections observed.", float64(inventory.ObservedConnections))
	writeMetric(w, "pq_shield_hybrid_tls_connections_total", "counter", "Completed public TLS connections using hybrid key exchange.", float64(inventory.HybridConnections))
	writeMetric(w, "pq_shield_classical_tls_connections_total", "counter", "Completed public TLS connections using classical key exchange.", float64(inventory.ClassicalConnections))
	writeMetric(w, "pq_shield_tls_handshake_failures_total", "counter", "Public TLS handshake failures observed.", float64(inventory.HandshakeFailures))
	writeMetric(w, "pq_shield_backend_failures_total", "counter", "Backend failures observed.", float64(summary.BackendFailures))
	writeMetric(w, "pq_shield_security_events_retained", "gauge", "Security events currently retained in memory.", float64(summary.Events.Total))
	backendUp := 0.0
	if stats.BackendStatus == "connected" {
		backendUp = 1
	}
	writeMetric(w, "pq_shield_backend_up", "gauge", "Whether the latest backend check succeeded.", backendUp)
}

func writeMetric(w http.ResponseWriter, name, metricType, help string, value float64) {
	_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %g\n", name, help, name, metricType, name, value)
}
