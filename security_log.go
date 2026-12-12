package main

import (
	"log"
	"log/slog"
	"net"
	"strings"
)

type handshakeLogWriter struct {
	monitor *SecurityMonitor
}

const maxServerErrorDetail = 1024

// serverErrorDetail keeps enough of a panic message, stack or error text to
// debug it without allowing an unbounded log line.
func serverErrorDetail(value string) string {
	value = strings.TrimSpace(value)
	if len(value) <= maxServerErrorDetail {
		return value
	}
	return value[:maxServerErrorDetail] + "...(truncated)"
}

func (w handshakeLogWriter) Write(p []byte) (int, error) {
	line := strings.TrimSpace(string(p))
	const marker = "http: TLS handshake error from "
	if index := strings.Index(line, marker); index >= 0 {
		rest := line[index+len(marker):]
		remoteAddr := rest
		detail := ""
		if parts := strings.SplitN(rest, ": ", 2); len(parts) == 2 {
			remoteAddr, detail = parts[0], parts[1]
		}
		if _, _, err := net.SplitHostPort(remoteAddr); err == nil && !w.monitor.ConsumeExpectedRejection(remoteAddr) {
			w.monitor.RecordTLSFailure(remoteAddr, "handshake_failure", nil)
		}
		slog.Error("TLS handshake failed", "source_ip", sourceIP(remoteAddr), "detail", serverErrorDetail(detail))
	} else {
		// Panic messages, stack traces and other server errors must remain
		// visible for debugging. The HTTP server never supplies request
		// headers, bodies, URLs or query strings here, and this writer adds
		// none.
		slog.Error("HTTP server reported an error", "detail", serverErrorDetail(line))
	}
	return len(p), nil
}

func securityServerLogger(monitor *SecurityMonitor) *log.Logger {
	return log.New(handshakeLogWriter{monitor: monitor}, "", 0)
}
