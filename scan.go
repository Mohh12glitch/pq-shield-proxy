package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const defaultScanTimeout = 10 * time.Second

// ScanOptions configures a TLS scan. RootCAs overrides the system trust store
// for tests; production calls leave it nil and use the system roots.
type ScanOptions struct {
	Timeout time.Duration
	RootCAs *x509.CertPool
	Now     func() time.Time
}

// ScanProbeResult is the outcome of one TLS handshake attempt with a fixed
// key-exchange policy.
type ScanProbeResult struct {
	Success          bool   `json:"success"`
	TLSVersion       string `json:"tls_version,omitempty"`
	KeyExchangeGroup string `json:"key_exchange_group,omitempty"`
	HybridMLKEM      bool   `json:"hybrid_mlkem"`
	Error            string `json:"error,omitempty"`

	verificationFailed bool
}

// ScanProbes holds the independent handshake attempts.
type ScanProbes struct {
	Default   ScanProbeResult `json:"default"`
	Hybrid    ScanProbeResult `json:"hybrid"`
	Classical ScanProbeResult `json:"classical"`
}

// ScanReport is the result of inspecting one HTTPS server.
type ScanReport struct {
	Target                        string     `json:"target"`
	ScannedAt                     string     `json:"scanned_at"`
	TLSVersion                    string     `json:"tls_version"`
	KeyExchangeGroup              string     `json:"key_exchange_group"`
	HybridMLKEM                   bool       `json:"hybrid_mlkem"`
	CertificateSignatureAlgorithm string     `json:"certificate_signature_algorithm"`
	CertificateExpiresAt          string     `json:"certificate_expires_at"`
	CertificateDaysUntilExpiry    *int       `json:"certificate_days_until_expiry"`
	CertificateVerified           bool       `json:"certificate_verified"`
	AcceptsHybrid                 bool       `json:"accepts_hybrid"`
	AcceptsClassicalOnly          bool       `json:"accepts_classical_only"`
	Probes                        ScanProbes `json:"probes"`
	Findings                      []string   `json:"findings"`
}

func (o ScanOptions) timeout() time.Duration {
	if o.Timeout <= 0 {
		return defaultScanTimeout
	}
	return o.Timeout
}

func (o ScanOptions) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// scanTLS inspects target (host:port). Certificate verification stays enabled:
// a verification failure is recorded as a finding, never bypassed.
func scanTLS(ctx context.Context, target string, options ScanOptions) ScanReport {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		report := ScanReport{Target: target, ScannedAt: options.now().UTC().Format(time.RFC3339), Findings: []string{"invalid target: " + err.Error()}}
		return report
	}

	report := ScanReport{
		Target:    target,
		ScannedAt: options.now().UTC().Format(time.RFC3339),
		Findings:  []string{},
	}

	var defaultLeaf, hybridLeaf, classicalLeaf *x509.Certificate
	report.Probes.Default, defaultLeaf = probeScan(ctx, target, host, nil, options)
	report.Probes.Hybrid, hybridLeaf = probeScan(ctx, target, host, []tls.CurveID{tls.X25519MLKEM768}, options)
	report.Probes.Classical, classicalLeaf = probeScan(ctx, target, host, []tls.CurveID{tls.X25519, tls.CurveP256}, options)

	summary := report.Probes.Default
	leaf := defaultLeaf
	if !summary.Success && report.Probes.Hybrid.Success {
		summary, leaf = report.Probes.Hybrid, hybridLeaf
	}
	if !summary.Success && report.Probes.Classical.Success {
		summary, leaf = report.Probes.Classical, classicalLeaf
	}
	if leaf == nil {
		leaf = hybridLeaf
	}
	if leaf == nil {
		leaf = classicalLeaf
	}

	report.TLSVersion = summary.TLSVersion
	report.KeyExchangeGroup = summary.KeyExchangeGroup
	report.HybridMLKEM = summary.HybridMLKEM
	report.AcceptsHybrid = report.Probes.Hybrid.Success
	report.AcceptsClassicalOnly = report.Probes.Classical.Success
	report.CertificateVerified = report.Probes.Default.Success || report.Probes.Hybrid.Success || report.Probes.Classical.Success

	now := options.now()
	if leaf != nil {
		report.CertificateSignatureAlgorithm = leaf.SignatureAlgorithm.String()
		report.CertificateExpiresAt = leaf.NotAfter.UTC().Format(time.RFC3339)
		days := int(leaf.NotAfter.Sub(now).Hours() / 24)
		report.CertificateDaysUntilExpiry = &days
	}

	report.Findings = scanFindings(report, leaf, now)
	return report
}

func scanFindings(report ScanReport, leaf *x509.Certificate, now time.Time) []string {
	findings := []string{}
	add := func(message string) {
		for _, existing := range findings {
			if existing == message {
				return
			}
		}
		findings = append(findings, message)
	}

	if !report.Probes.Default.Success {
		errText := report.Probes.Default.Error
		if report.Probes.Default.verificationFailed {
			add("certificate verification failed: " + errText)
		} else {
			add("TLS connection failed: " + errText)
		}
	}
	if report.CertificateVerified {
		if !report.AcceptsHybrid {
			add("server did not negotiate the hybrid X25519MLKEM768 key exchange")
		}
		if !report.AcceptsClassicalOnly {
			add("server did not accept a classical-only key exchange (X25519 or P-256)")
		}
	}
	if leaf != nil {
		if now.After(leaf.NotAfter) {
			add("certificate expired at " + leaf.NotAfter.UTC().Format(time.RFC3339))
		} else if days := int(leaf.NotAfter.Sub(now).Hours() / 24); days <= 30 {
			add(fmt.Sprintf("certificate expires in %d days, at %s", days, leaf.NotAfter.UTC().Format(time.RFC3339)))
		}
	}
	return findings
}

func probeScan(ctx context.Context, target, serverName string, curves []tls.CurveID, options ScanOptions) (ScanProbeResult, *x509.Certificate) {
	result := ScanProbeResult{}
	probeCtx, cancel := context.WithTimeout(ctx, options.timeout())
	defer cancel()

	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: serverName,
		RootCAs:    options.RootCAs,
	}
	if curves != nil {
		cfg.CurvePreferences = curves
	}

	rawConn, err := (&net.Dialer{}).DialContext(probeCtx, "tcp", target)
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	conn := tls.Client(rawConn, cfg)
	defer conn.Close()

	handshakeErr := conn.HandshakeContext(probeCtx)
	state := conn.ConnectionState()
	var leaf *x509.Certificate
	if len(state.PeerCertificates) > 0 {
		leaf = state.PeerCertificates[0]
	}
	if handshakeErr != nil {
		// A failed verification still carries the certificate that was
		// presented, so the report can show its algorithm and expiry.
		var verifyErr *tls.CertificateVerificationError
		if errors.As(handshakeErr, &verifyErr) {
			result.verificationFailed = true
			if len(verifyErr.UnverifiedCertificates) > 0 {
				leaf = verifyErr.UnverifiedCertificates[0]
			}
		}
		result.Error = handshakeErr.Error()
		result.TLSVersion = tls.VersionName(state.Version)
		return result, leaf
	}

	result.Success = true
	result.TLSVersion = tls.VersionName(state.Version)
	result.KeyExchangeGroup = state.CurveID.String()
	result.HybridMLKEM = isHybridKeyExchange(result.KeyExchangeGroup)
	return result, leaf
}

// isHybridKeyExchange reports whether the negotiated group is a hybrid
// ML-KEM construction. Only the key exchange is post-quantum.
func isHybridKeyExchange(group string) bool {
	return strings.Contains(group, "MLKEM")
}

// normalizeScanTarget accepts host:port, host (port 443) and bare IP addresses.
func normalizeScanTarget(target string) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", errors.New("target is required")
	}
	if strings.ContainsAny(target, "/?#") {
		return "", errors.New("target must be a host name or address with an optional port, not a URL")
	}
	host, port, err := net.SplitHostPort(target)
	if err == nil {
		if host == "" {
			return "", errors.New("target host is required")
		}
		if number, convErr := strconv.Atoi(port); convErr != nil || number < 1 || number > 65535 {
			return "", errors.New("target port must be between 1 and 65535")
		}
		return net.JoinHostPort(host, port), nil
	}
	if net.ParseIP(target) != nil {
		return net.JoinHostPort(target, "443"), nil
	}
	if strings.Contains(target, ":") {
		return "", errors.New("target must be host:port (IPv6 addresses need brackets, for example [::1]:443)")
	}
	return net.JoinHostPort(target, "443"), nil
}

// runScanCommand implements `pq-shield scan`. It returns a process exit code.
func runScanCommand(args []string, stdout, stderr io.Writer, options ScanOptions) int {
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	jsonOutput := flags.Bool("json", false, "print the report as JSON")
	timeout := flags.Duration("timeout", defaultScanTimeout, "timeout for each TLS probe")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: pq-shield scan [--json] [--timeout 10s] host[:port]")
		return 2
	}
	if *timeout <= 0 || *timeout > 5*time.Minute {
		fmt.Fprintln(stderr, "scan: timeout must be greater than 0 and at most 5m")
		return 2
	}
	target, err := normalizeScanTarget(flags.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "scan: %v\n", err)
		return 2
	}

	options.Timeout = *timeout
	report := scanTLS(context.Background(), target, options)
	if *jsonOutput {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(report); err != nil {
			fmt.Fprintf(stderr, "scan: could not write JSON: %v\n", err)
			return 1
		}
	} else {
		writeScanText(stdout, report)
	}
	if !report.CertificateVerified {
		return 1
	}
	return 0
}

func writeScanText(w io.Writer, report ScanReport) {
	fmt.Fprintln(w, "PQ Shield TLS scan")
	fmt.Fprintf(w, "Target:                       %s\n", report.Target)
	fmt.Fprintf(w, "Scanned at:                   %s\n", report.ScannedAt)
	fmt.Fprintf(w, "TLS version:                  %s\n", scanValue(report.TLSVersion))
	fmt.Fprintf(w, "Key exchange group:           %s\n", scanValue(report.KeyExchangeGroup))
	fmt.Fprintf(w, "Hybrid ML-KEM key exchange:   %s\n", scanYesNo(report.HybridMLKEM))
	fmt.Fprintf(w, "Certificate signature:        %s\n", scanValue(report.CertificateSignatureAlgorithm))
	fmt.Fprintf(w, "Certificate expires:          %s\n", scanExpiry(report))
	fmt.Fprintf(w, "Certificate verified:         %s\n", scanYesNo(report.CertificateVerified))
	fmt.Fprintf(w, "Accepts hybrid key exchange:  %s\n", scanYesNo(report.AcceptsHybrid))
	fmt.Fprintf(w, "Accepts classical-only:       %s\n", scanYesNo(report.AcceptsClassicalOnly))
	if len(report.Findings) == 0 {
		fmt.Fprintln(w, "Findings:                     none")
		return
	}
	fmt.Fprintln(w, "Findings:")
	for _, finding := range report.Findings {
		fmt.Fprintf(w, "  - %s\n", finding)
	}
}

func scanValue(value string) string {
	if value == "" {
		return "unknown"
	}
	return value
}

func scanYesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func scanExpiry(report ScanReport) string {
	if report.CertificateExpiresAt == "" {
		return "unknown"
	}
	if report.CertificateDaysUntilExpiry == nil {
		return report.CertificateExpiresAt
	}
	return fmt.Sprintf("%s (%d days)", report.CertificateExpiresAt, *report.CertificateDaysUntilExpiry)
}
