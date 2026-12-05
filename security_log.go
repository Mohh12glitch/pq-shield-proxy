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

func (w handshakeLogWriter) Write(p []byte) (int, error) {
	line := strings.TrimSpace(string(p))
	const marker = "http: TLS handshake error from "
	if index := strings.Index(line, marker); index >= 0 {
		remoteAddr := strings.SplitN(line[index+len(marker):], ": ", 2)[0]
		if _, _, err := net.SplitHostPort(remoteAddr); err == nil && !w.monitor.ConsumeExpectedRejection(remoteAddr) {
			w.monitor.RecordTLSFailure(remoteAddr, "handshake_failure", nil)
		}
		slog.Error("TLS handshake failed", "source_ip", sourceIP(remoteAddr))
	} else {
		slog.Error("HTTP server reported an internal error")
	}
	return len(p), nil
}

func securityServerLogger(monitor *SecurityMonitor) *log.Logger {
	return log.New(handshakeLogWriter{monitor: monitor}, "", 0)
}
