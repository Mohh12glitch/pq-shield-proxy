package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func startScanTestServer(t *testing.T, curves []tls.CurveID) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: curves}
	server.StartTLS()
	t.Cleanup(server.Close)

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	return server, pool
}

func TestScanReportsHybridAndCertificateDetails(t *testing.T) {
	server, pool := startScanTestServer(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	report := scanTLS(context.Background(), server.Listener.Addr().String(), ScanOptions{
		RootCAs: pool,
		Timeout: 5 * time.Second,
		Now:     func() time.Time { return now },
	})

	if !report.CertificateVerified {
		t.Fatalf("certificate was not verified: %+v", report.Probes)
	}
	if report.TLSVersion != "TLS 1.3" {
		t.Fatalf("TLS version is %q, want TLS 1.3", report.TLSVersion)
	}
	if report.KeyExchangeGroup != "X25519MLKEM768" {
		t.Fatalf("key exchange group is %q, want X25519MLKEM768", report.KeyExchangeGroup)
	}
	if !report.HybridMLKEM {
		t.Fatal("hybrid ML-KEM was not reported")
	}
	if report.CertificateSignatureAlgorithm == "" {
		t.Fatal("certificate signature algorithm is missing")
	}
	if report.CertificateExpiresAt == "" || report.CertificateDaysUntilExpiry == nil {
		t.Fatalf("certificate expiry is missing: %+v", report)
	}
	if !report.AcceptsHybrid {
		t.Fatal("server should accept hybrid key exchange")
	}
	if !report.AcceptsClassicalOnly {
		t.Fatal("server should accept classical-only key exchange")
	}
	for _, finding := range report.Findings {
		t.Errorf("unexpected finding: %s", finding)
	}
}

func TestScanDetectsClassicalOnlyServer(t *testing.T) {
	server, pool := startScanTestServer(t, []tls.CurveID{tls.X25519, tls.CurveP256})
	report := scanTLS(context.Background(), server.Listener.Addr().String(), ScanOptions{RootCAs: pool, Timeout: 5 * time.Second})

	if report.AcceptsHybrid {
		t.Fatal("classical-only server was reported as accepting hybrid")
	}
	if !report.AcceptsClassicalOnly {
		t.Fatal("classical-only server was not detected")
	}
	if report.HybridMLKEM {
		t.Fatal("negotiated group was reported as hybrid")
	}
	if report.KeyExchangeGroup == "" {
		t.Fatal("negotiated classical group is missing")
	}
	if !strings.Contains(strings.Join(report.Findings, "\n"), "hybrid X25519MLKEM768") {
		t.Fatalf("missing hybrid finding: %v", report.Findings)
	}
}

func TestScanDetectsHybridOnlyServer(t *testing.T) {
	server, pool := startScanTestServer(t, []tls.CurveID{tls.X25519MLKEM768})
	report := scanTLS(context.Background(), server.Listener.Addr().String(), ScanOptions{RootCAs: pool, Timeout: 5 * time.Second})

	if !report.AcceptsHybrid {
		t.Fatal("hybrid-only server was not detected")
	}
	if report.AcceptsClassicalOnly {
		t.Fatal("hybrid-only server was reported as accepting classical-only key exchange")
	}
	if !strings.Contains(strings.Join(report.Findings, "\n"), "classical-only") {
		t.Fatalf("missing classical-only finding: %v", report.Findings)
	}
}

func TestScanReportsCertificateVerificationFailure(t *testing.T) {
	server, _ := startScanTestServer(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	report := scanTLS(context.Background(), server.Listener.Addr().String(), ScanOptions{
		RootCAs: x509.NewCertPool(), // Trust nothing, so verification must fail.
		Timeout: 5 * time.Second,
	})

	if report.CertificateVerified {
		t.Fatal("untrusted certificate was reported as verified")
	}
	if report.Probes.Default.Success || report.Probes.Hybrid.Success || report.Probes.Classical.Success {
		t.Fatalf("probes succeeded without a trusted certificate: %+v", report.Probes)
	}
	if !strings.Contains(strings.Join(report.Findings, "\n"), "certificate verification failed") {
		t.Fatalf("verification failure is missing from findings: %v", report.Findings)
	}
	if report.CertificateSignatureAlgorithm == "" {
		t.Fatal("presented certificate details should still be reported")
	}
}

func TestScanCommandJSONOutput(t *testing.T) {
	server, pool := startScanTestServer(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	var stdout, stderr bytes.Buffer
	code := runScanCommand([]string{"--json", server.Listener.Addr().String()}, &stdout, &stderr, ScanOptions{
		RootCAs: pool,
		Timeout: 5 * time.Second,
	})
	if code != 0 {
		t.Fatalf("scan exited with %d: %s", code, stderr.String())
	}

	var report ScanReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("scan output is not JSON: %v\n%s", err, stdout.String())
	}
	if report.Target != server.Listener.Addr().String() {
		t.Fatalf("target is %q, want %q", report.Target, server.Listener.Addr().String())
	}
	if !report.CertificateVerified || !report.AcceptsHybrid || !report.HybridMLKEM {
		t.Fatalf("unexpected JSON report: %+v", report)
	}
}

func TestScanCommandTextOutput(t *testing.T) {
	server, pool := startScanTestServer(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	var stdout, stderr bytes.Buffer
	code := runScanCommand([]string{server.Listener.Addr().String()}, &stdout, &stderr, ScanOptions{
		RootCAs: pool,
		Timeout: 5 * time.Second,
	})
	if code != 0 {
		t.Fatalf("scan exited with %d: %s", code, stderr.String())
	}
	for _, want := range []string{
		"PQ Shield TLS scan",
		"TLS version:                  TLS 1.3",
		"Key exchange group:           X25519MLKEM768",
		"Certificate signature:",
		"Accepts hybrid key exchange:  yes",
		"Findings:                     none",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("text output is missing %q:\n%s", want, stdout.String())
		}
	}
}

func TestScanCommandRejectsBadTarget(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"https://example.com"},
		{"example.com:0"},
	} {
		var stdout, stderr bytes.Buffer
		if code := runScanCommand(args, &stdout, &stderr, ScanOptions{}); code != 2 {
			t.Fatalf("args %v exited with %d, want 2 (stderr: %s)", args, code, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("args %v wrote output: %s", args, stdout.String())
		}
	}
}

func TestNormalizeScanTarget(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"example.com", "example.com:443", false},
		{"example.com:8443", "example.com:8443", false},
		{"127.0.0.1", "127.0.0.1:443", false},
		{"127.0.0.1:8443", "127.0.0.1:8443", false},
		{"::1", "[::1]:443", false},
		{"[::1]:8443", "[::1]:8443", false},
		{" example.com ", "example.com:443", false},
		{"", "", true},
		{"example.com:0", "", true},
		{"example.com:70000", "", true},
		{"example.com:https", "", true},
		{"https://example.com", "", true},
		{"example.com/path", "", true},
	}
	for _, tc := range cases {
		got, err := normalizeScanTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("normalizeScanTarget(%q) = %q, want an error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("normalizeScanTarget(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("normalizeScanTarget(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestScanUsesTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// Accept but never speak TLS, so the client must time out.
			go func(c net.Conn) {
				defer c.Close()
				time.Sleep(500 * time.Millisecond)
			}(conn)
		}
	}()

	report := scanTLS(context.Background(), listener.Addr().String(), ScanOptions{Timeout: 100 * time.Millisecond})
	listener.Close()
	<-done

	if report.Probes.Default.Success {
		t.Fatalf("handshake against a silent server succeeded: %+v", report.Probes.Default)
	}
	message := strings.ToLower(report.Probes.Default.Error)
	if !strings.Contains(message, "timeout") && !strings.Contains(message, "deadline") {
		t.Fatalf("timeout was not reported: %s", report.Probes.Default.Error)
	}
}
