// PQ Shield Proxy
//
// Terminates client TLS using TLS 1.3 and hybrid X25519MLKEM768 key exchange
// when supported by the client and Go runtime, then forwards requests to a
// configured backend.
//
// Client --(TLS 1.3 / optional hybrid KEX)--> PQ Shield --> Backend
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed dashboard.html
var dashboardHTML []byte

// Config is loaded from a JSON file (see config.example.json).
type Config struct {
	Listen                        string   `json:"listen"`
	AdminListen                   string   `json:"admin_listen"`
	Backend                       string   `json:"backend"`
	CertFile                      string   `json:"cert_file"`
	KeyFile                       string   `json:"key_file"`
	Policy                        string   `json:"policy"`
	AllowInsecureBackend          bool     `json:"allow_insecure_backend"`
	PreserveHost                  bool     `json:"preserve_host"`
	BackendCAFile                 string   `json:"backend_ca_file"`
	HealthCheckPath               string   `json:"health_check_path"`
	HealthCheckMethod             string   `json:"health_check_method"`
	HealthCheckTimeout            string   `json:"health_check_timeout"`
	BackendResponseHeaderTimeout  string   `json:"backend_response_header_timeout"`
	BackendMaxConnsPerHost        int      `json:"backend_max_conns_per_host"`
	BackendMaxIdleConnsPerHost    int      `json:"backend_max_idle_conns_per_host"`
	RateLimitRequests             int      `json:"rate_limit_requests"`
	RateLimitWindow               string   `json:"rate_limit_window"`
	MaxConcurrentConnectionsPerIP int      `json:"max_concurrent_connections_per_ip"`
	OperationalAllowedCIDRs       []string `json:"operational_allowed_cidrs"`
	SecurityEventRetention        string   `json:"security_event_retention"`
	SecurityEventMax              int      `json:"security_event_max"`
	SecurityWindow                string   `json:"security_window"`
	AlertCooldown                 string   `json:"alert_cooldown"`
	ClassicalAlertThreshold       int      `json:"classical_alert_threshold"`
	TLSFailureAlertThreshold      int      `json:"tls_failure_alert_threshold"`
	BackendFailureAlertThreshold  int      `json:"backend_failure_alert_threshold"`
	FailedRequestThreshold        int      `json:"failed_request_threshold"`
	RequestRateThreshold          int      `json:"request_rate_threshold"`
}

func (c *Config) applyDefaults() {
	if c.Listen == "" {
		c.Listen = ":8443"
	}
	if c.Backend == "" {
		c.Backend = "https://127.0.0.1:5000"
	}
	if c.Policy == "" {
		c.Policy = "allow_classical"
	}
	if c.HealthCheckPath == "" {
		c.HealthCheckPath = "/"
	}
	if c.HealthCheckMethod == "" {
		c.HealthCheckMethod = http.MethodHead
	}
	if c.HealthCheckTimeout == "" {
		c.HealthCheckTimeout = "3s"
	}
	if c.BackendResponseHeaderTimeout == "" {
		c.BackendResponseHeaderTimeout = "30s"
	}
	if c.BackendMaxConnsPerHost == 0 {
		c.BackendMaxConnsPerHost = 256
	}
	if c.BackendMaxIdleConnsPerHost == 0 {
		c.BackendMaxIdleConnsPerHost = 32
	}
	if c.RateLimitWindow == "" {
		c.RateLimitWindow = "1m"
	}
	if c.OperationalAllowedCIDRs == nil {
		c.OperationalAllowedCIDRs = []string{"127.0.0.1/32", "::1/128"}
	}
	if c.SecurityEventRetention == "" {
		c.SecurityEventRetention = "24h"
	}
	if c.SecurityEventMax == 0 {
		c.SecurityEventMax = 2000
	}
	if c.SecurityWindow == "" {
		c.SecurityWindow = "1m"
	}
	if c.AlertCooldown == "" {
		c.AlertCooldown = "5m"
	}
	if c.ClassicalAlertThreshold == 0 {
		c.ClassicalAlertThreshold = 1
	}
	if c.TLSFailureAlertThreshold == 0 {
		c.TLSFailureAlertThreshold = 5
	}
	if c.BackendFailureAlertThreshold == 0 {
		c.BackendFailureAlertThreshold = 3
	}
	if c.RequestRateThreshold == 0 {
		c.RequestRateThreshold = 120
	}
	if c.FailedRequestThreshold == 0 {
		c.FailedRequestThreshold = 5
	}
}

func (c *Config) validate() error {
	if c.AdminListen != "" {
		_, port, err := net.SplitHostPort(c.AdminListen)
		portNumber, portErr := strconv.Atoi(port)
		if err != nil || portErr != nil || portNumber < 0 || portNumber > 65535 {
			return errors.New("admin_listen must be a valid host:port address")
		}
	}
	if c.Policy != "allow_classical" && c.Policy != "require_pq" {
		return fmt.Errorf("policy must be %q or %q", "allow_classical", "require_pq")
	}

	backend, err := url.Parse(c.Backend)
	if err != nil {
		// url.Parse includes the supplied URL in its error; configuration URLs
		// can contain sensitive path or query values.
		return errors.New("bad backend URL syntax")
	}
	if !backend.IsAbs() || backend.Host == "" || backend.Opaque != "" {
		return errors.New("backend must be an absolute URL with a host")
	}
	if backend.Scheme != "https" && backend.Scheme != "http" {
		return errors.New("backend URL scheme must be http or https")
	}
	if backend.User != nil {
		return errors.New("backend URL must not contain embedded credentials")
	}
	if backend.Fragment != "" {
		return errors.New("backend URL must not contain a fragment")
	}
	if backend.Scheme == "http" && !c.AllowInsecureBackend {
		return errors.New("plain HTTP backend is disabled; use HTTPS or explicitly set allow_insecure_backend to true for a trusted local network")
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		return errors.New("cert_file and key_file must be set together")
	}
	if c.HealthCheckMethod != http.MethodHead && c.HealthCheckMethod != http.MethodGet {
		return errors.New("health_check_method must be GET or HEAD")
	}
	probePath, err := url.ParseRequestURI(c.HealthCheckPath)
	if err != nil || !strings.HasPrefix(c.HealthCheckPath, "/") || strings.HasPrefix(c.HealthCheckPath, "//") || strings.ContainsAny(c.HealthCheckPath, "?#") || probePath.IsAbs() || probePath.Host != "" || probePath.RawQuery != "" || probePath.Fragment != "" {
		return errors.New("health_check_path must be an absolute path without a query or fragment")
	}
	if _, err := boundedDuration("health_check_timeout", c.HealthCheckTimeout, 30*time.Second); err != nil {
		return err
	}
	if _, err := boundedDuration("backend_response_header_timeout", c.BackendResponseHeaderTimeout, 5*time.Minute); err != nil {
		return err
	}
	if _, err := boundedDuration("rate_limit_window", c.RateLimitWindow, time.Hour); err != nil {
		return err
	}
	if c.RateLimitRequests < 0 || c.RateLimitRequests > 1_000_000 {
		return errors.New("rate_limit_requests must be between 0 and 1000000")
	}
	if c.MaxConcurrentConnectionsPerIP < 0 || c.MaxConcurrentConnectionsPerIP > 100000 {
		return errors.New("max_concurrent_connections_per_ip must be between 0 and 100000")
	}
	if c.BackendMaxConnsPerHost < 1 || c.BackendMaxConnsPerHost > 100000 {
		return errors.New("backend_max_conns_per_host must be between 1 and 100000")
	}
	if c.BackendMaxIdleConnsPerHost < 1 || c.BackendMaxIdleConnsPerHost > c.BackendMaxConnsPerHost {
		return errors.New("backend_max_idle_conns_per_host must be between 1 and backend_max_conns_per_host")
	}
	if _, err := boundedDuration("security_event_retention", c.SecurityEventRetention, 30*24*time.Hour); err != nil {
		return err
	}
	if _, err := boundedDuration("security_window", c.SecurityWindow, time.Hour); err != nil {
		return err
	}
	if _, err := boundedDuration("alert_cooldown", c.AlertCooldown, 24*time.Hour); err != nil {
		return err
	}
	if c.SecurityEventMax < 1 || c.SecurityEventMax > 100000 {
		return errors.New("security_event_max must be between 1 and 100000")
	}
	for name, threshold := range map[string]int{
		"classical_alert_threshold":       c.ClassicalAlertThreshold,
		"tls_failure_alert_threshold":     c.TLSFailureAlertThreshold,
		"backend_failure_alert_threshold": c.BackendFailureAlertThreshold,
		"failed_request_threshold":        c.FailedRequestThreshold,
		"request_rate_threshold":          c.RequestRateThreshold,
	} {
		if threshold < 1 || threshold > 100000 {
			return fmt.Errorf("%s must be between 1 and 100000", name)
		}
	}
	for _, cidr := range c.OperationalAllowedCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return errors.New("operational_allowed_cidrs contains an invalid CIDR")
		}
	}
	return nil
}

func boundedDuration(name, value string, maximum time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 || d > maximum {
		return 0, fmt.Errorf("%s must be a duration greater than 0 and at most %s", name, maximum)
	}
	return d, nil
}

func applyEnvironment(cfg *Config) error {
	for _, setting := range []struct {
		name string
		set  func(string)
	}{
		{"PQSHIELD_LISTEN", func(v string) { cfg.Listen = v }},
		{"PQSHIELD_ADMIN_LISTEN", func(v string) { cfg.AdminListen = v }},
		{"PQSHIELD_BACKEND", func(v string) { cfg.Backend = v }},
		{"PQSHIELD_CERT_FILE", func(v string) { cfg.CertFile = v }},
		{"PQSHIELD_KEY_FILE", func(v string) { cfg.KeyFile = v }},
		{"PQSHIELD_POLICY", func(v string) { cfg.Policy = v }},
		{"PQSHIELD_BACKEND_CA_FILE", func(v string) { cfg.BackendCAFile = v }},
		{"PQSHIELD_HEALTH_CHECK_PATH", func(v string) { cfg.HealthCheckPath = v }},
		{"PQSHIELD_HEALTH_CHECK_METHOD", func(v string) { cfg.HealthCheckMethod = strings.ToUpper(v) }},
		{"PQSHIELD_HEALTH_CHECK_TIMEOUT", func(v string) { cfg.HealthCheckTimeout = v }},
		{"PQSHIELD_BACKEND_RESPONSE_HEADER_TIMEOUT", func(v string) { cfg.BackendResponseHeaderTimeout = v }},
		{"PQSHIELD_RATE_LIMIT_WINDOW", func(v string) { cfg.RateLimitWindow = v }},
		{"PQSHIELD_SECURITY_EVENT_RETENTION", func(v string) { cfg.SecurityEventRetention = v }},
		{"PQSHIELD_SECURITY_WINDOW", func(v string) { cfg.SecurityWindow = v }},
		{"PQSHIELD_ALERT_COOLDOWN", func(v string) { cfg.AlertCooldown = v }},
	} {
		if value := os.Getenv(setting.name); value != "" {
			setting.set(value)
		}
	}
	if value := os.Getenv("PQSHIELD_OPERATIONAL_ALLOWED_CIDRS"); value != "" {
		cfg.OperationalAllowedCIDRs = splitCSV(value)
	}
	for _, setting := range []struct {
		name string
		set  func(int)
	}{
		{"PQSHIELD_SECURITY_EVENT_MAX", func(v int) { cfg.SecurityEventMax = v }},
		{"PQSHIELD_BACKEND_MAX_CONNS_PER_HOST", func(v int) { cfg.BackendMaxConnsPerHost = v }},
		{"PQSHIELD_BACKEND_MAX_IDLE_CONNS_PER_HOST", func(v int) { cfg.BackendMaxIdleConnsPerHost = v }},
		{"PQSHIELD_RATE_LIMIT_REQUESTS", func(v int) { cfg.RateLimitRequests = v }},
		{"PQSHIELD_MAX_CONCURRENT_CONNECTIONS_PER_IP", func(v int) { cfg.MaxConcurrentConnectionsPerIP = v }},
		{"PQSHIELD_CLASSICAL_ALERT_THRESHOLD", func(v int) { cfg.ClassicalAlertThreshold = v }},
		{"PQSHIELD_TLS_FAILURE_ALERT_THRESHOLD", func(v int) { cfg.TLSFailureAlertThreshold = v }},
		{"PQSHIELD_BACKEND_FAILURE_ALERT_THRESHOLD", func(v int) { cfg.BackendFailureAlertThreshold = v }},
		{"PQSHIELD_FAILED_REQUEST_THRESHOLD", func(v int) { cfg.FailedRequestThreshold = v }},
		{"PQSHIELD_REQUEST_RATE_THRESHOLD", func(v int) { cfg.RequestRateThreshold = v }},
	} {
		if value := os.Getenv(setting.name); value != "" {
			parsed, err := strconv.Atoi(value)
			if err != nil {
				return fmt.Errorf("%s must be an integer", setting.name)
			}
			setting.set(parsed)
		}
	}
	for _, setting := range []struct {
		name string
		set  func(bool)
	}{
		{"PQSHIELD_ALLOW_INSECURE_BACKEND", func(v bool) { cfg.AllowInsecureBackend = v }},
		{"PQSHIELD_PRESERVE_HOST", func(v bool) { cfg.PreserveHost = v }},
	} {
		if value := os.Getenv(setting.name); value != "" {
			parsed, err := strconv.ParseBool(value)
			if err != nil {
				return fmt.Errorf("%s must be true or false", setting.name)
			}
			setting.set(parsed)
		}
	}
	return nil
}

func splitCSV(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

// StatsSnapshot is a consistent copy of the counters.
type StatsSnapshot struct {
	Started          time.Time      `json:"started"`
	Total            int            `json:"total_requests"`
	PQ               int            `json:"pq_protected"`
	Classical        int            `json:"classical_only"`
	ByGroup          map[string]int `json:"by_key_exchange_group"`
	Policy           string         `json:"policy"`
	TLSVersion       string         `json:"tls_version"`
	Backend          string         `json:"backend"`
	BackendStatus    string         `json:"backend_status"`
	BackendCheckedAt time.Time      `json:"backend_checked_at,omitempty"`
}

// Stats counts requests by the key-exchange group negotiated on the client
// connection. It does not count unique users or TLS handshakes.
type Stats struct {
	mu   sync.Mutex
	data StatsSnapshot
}

func newStats() *Stats {
	return &Stats{data: StatsSnapshot{
		Started:       time.Now().UTC(),
		ByGroup:       map[string]int{},
		BackendStatus: "awaiting_request",
	}}
}

func (s *Stats) setSystemInfo(policy, backend string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Policy = policy
	s.data.TLSVersion = "TLS 1.3 minimum"
	s.data.Backend = backend
}

func (s *Stats) recordBackendResult(available bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if available {
		s.data.BackendStatus = "connected"
	} else {
		s.data.BackendStatus = "unavailable"
	}
	s.data.BackendCheckedAt = time.Now().UTC()
}

func (s *Stats) record(group string, pq bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.data.Total++
	s.data.ByGroup[group]++
	if pq {
		s.data.PQ++
	} else {
		s.data.Classical++
	}
}

func (s *Stats) snapshot() StatsSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()

	cp := s.data
	cp.ByGroup = make(map[string]int, len(s.data.ByGroup))
	for group, count := range s.data.ByGroup {
		cp.ByGroup[group] = count
	}
	return cp
}

// groupInfo returns the negotiated key-exchange group and whether it is PQ.
func groupInfo(r *http.Request) (string, bool) {
	if r.TLS == nil {
		return "none", false
	}
	name := r.TLS.CurveID.String()
	return name, isHybridKeyExchange(name)
}

func safeBackendAddress(target *url.URL) string {
	if target == nil {
		return ""
	}
	return target.Scheme + "://" + target.Host
}

func newBackendTransport(cfg *Config) (*http.Transport, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	transport.MaxConnsPerHost = cfg.BackendMaxConnsPerHost
	transport.MaxIdleConns = cfg.BackendMaxIdleConnsPerHost
	transport.MaxIdleConnsPerHost = cfg.BackendMaxIdleConnsPerHost
	transport.TLSHandshakeTimeout = 10 * time.Second
	responseHeaderTimeout, err := boundedDuration("backend_response_header_timeout", cfg.BackendResponseHeaderTimeout, 5*time.Minute)
	if err != nil {
		return nil, err
	}
	transport.ResponseHeaderTimeout = responseHeaderTimeout
	transport.ExpectContinueTimeout = time.Second
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.BackendCAFile != "" {
		pemData, err := os.ReadFile(cfg.BackendCAFile)
		if err != nil {
			return nil, errors.New("could not read backend CA file")
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pemData) {
			return nil, errors.New("backend CA file contains no valid certificates")
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	return transport, nil
}

func backendProbe(ctx context.Context, transport *http.Transport, target *url.URL, cfg *Config) bool {
	probeTarget := *target
	basePath := strings.TrimSuffix(target.Path, "/")
	probePath := path.Clean("/" + strings.TrimPrefix(cfg.HealthCheckPath, "/"))
	probeTarget.Path = path.Join(basePath, probePath)
	probeTarget.RawPath = ""
	probeTarget.RawQuery = ""
	req, err := http.NewRequestWithContext(ctx, cfg.HealthCheckMethod, probeTarget.String(), nil)
	if err != nil {
		return false
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 32<<10))
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func requireReadOnlyMethod(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

// newHandler builds the default public handler, including operational routes
// when admin_listen is empty.
func newHandler(cfg *Config, stats *Stats, monitors ...*SecurityMonitor) (http.Handler, error) {
	public, _, _, err := newHandlers(cfg, stats, monitors...)
	return public, err
}

// newHandlers builds public proxy and optional admin handlers from shared state.
func newHandlers(cfg *Config, stats *Stats, monitors ...*SecurityMonitor) (http.Handler, http.Handler, *IPLimiter, error) {
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, nil, nil, err
	}
	target, err := url.Parse(cfg.Backend)
	if err != nil {
		return nil, nil, nil, err
	}
	// Only expose the backend scheme and authority. Paths and query parameters
	// can contain deployment-specific or sensitive values.
	stats.setSystemInfo(cfg.Policy, safeBackendAddress(target))
	monitor := NewSecurityMonitor(cfg)
	if len(monitors) > 0 && monitors[0] != nil {
		monitor = monitors[0]
	}
	allowedPrefixes := operationalPrefixes(cfg.OperationalAllowedCIDRs)

	// The default TLS verification behavior is retained. In particular, do not
	// set InsecureSkipVerify: HTTPS upstream certificates must validate.
	transport, err := newBackendTransport(cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	probeTimeout, err := boundedDuration("health_check_timeout", cfg.HealthCheckTimeout, 30*time.Second)
	if err != nil {
		return nil, nil, nil, err
	}
	limiter := newIPLimiter(cfg)

	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			// SetURL clears the upstream Host so the backend address is used.
			// Legacy virtual hosts, redirects, cookies and CSRF origin checks
			// can need the client's original host instead. TLS verification
			// still uses the backend URL: this changes only the Host header.
			if cfg.PreserveHost {
				pr.Out.Host = pr.In.Host
			}
			// Do not let client-supplied forwarding metadata be mistaken for
			// values asserted by this proxy.
			for header := range pr.Out.Header {
				lower := strings.ToLower(header)
				if lower == "forwarded" || lower == "x-real-ip" || strings.HasPrefix(lower, "x-forwarded-") {
					delete(pr.Out.Header, header)
				}
			}
			pr.SetXForwarded()

			group, pq := groupInfo(pr.In)
			// Replace client-supplied values rather than trusting spoofable headers.
			pr.Out.Header.Set("X-PQ-Shield-Group", group)
			pr.Out.Header.Set("X-PQ-Shield-PQ", fmt.Sprint(pq))
			pr.Out = pr.Out.WithContext(context.WithValue(pr.Out.Context(), upstreamSourceKey{}, pr.In.RemoteAddr))
		},
		ModifyResponse: func(resp *http.Response) error {
			stats.recordBackendResult(true)
			monitor.RecordBackendSuccess()
			if resp.Request != nil {
				if remoteAddr, ok := resp.Request.Context().Value(upstreamSourceKey{}).(string); ok {
					monitor.RecordApplicationStatus(remoteAddr, resp.StatusCode)
				}
			}
			if resp.Request != nil {
				resp.Header.Set("X-PQ-Shield", resp.Request.Header.Get("X-PQ-Shield-Group"))
			}
			resp.Header.Set("X-Content-Type-Options", "nosniff")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, proxyErr error) {
			if !errors.Is(proxyErr, context.Canceled) {
				stats.recordBackendResult(false)
				var netErr net.Error
				monitor.RecordBackendFailure(r.RemoteAddr, errors.As(proxyErr, &netErr) && netErr.Timeout())
			}
			// Transport errors can include the complete upstream URL, including
			// paths and query values. Log only the error type.
			slog.Error("backend request failed", "error_type", fmt.Sprintf("%T", proxyErr))
			http.Error(w, "backend unavailable", http.StatusBadGateway)
		},
	}

	mux := http.NewServeMux()
	securityAPI := securityAPIHandler(monitor, allowedPrefixes)
	mux.HandleFunc("/__pqshield/metrics", metricsHandler(stats, monitor, allowedPrefixes))
	mux.Handle("/__pqshield/security/", securityAPI)
	mux.HandleFunc("/__pqshield/stats", func(w http.ResponseWriter, r *http.Request) {
		if !operationalAccessAllowed(r.RemoteAddr, allowedPrefixes) {
			operationalDenied(w)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			monitor.RecordUnexpectedMethod(r.RemoteAddr, r.Method)
		}
		if !requireReadOnlyMethod(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(stats.snapshot()); err != nil {
			slog.Error("could not encode stats response", "error_type", fmt.Sprintf("%T", err))
		}
	})
	// Keep the application's own /healthz and /readyz reachable: the proxy's
	// operational probes live under the reserved /__pqshield/ prefix.
	mux.HandleFunc("/__pqshield/healthz", func(w http.ResponseWriter, r *http.Request) {
		if !operationalAccessAllowed(r.RemoteAddr, allowedPrefixes) {
			operationalDenied(w)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			monitor.RecordUnexpectedMethod(r.RemoteAddr, r.Method)
		}
		if !requireReadOnlyMethod(w, r) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/__pqshield/readyz", func(w http.ResponseWriter, r *http.Request) {
		if !operationalAccessAllowed(r.RemoteAddr, allowedPrefixes) {
			operationalDenied(w)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			monitor.RecordUnexpectedMethod(r.RemoteAddr, r.Method)
		}
		if !requireReadOnlyMethod(w, r) {
			return
		}
		probeCtx, cancel := context.WithTimeout(r.Context(), probeTimeout)
		defer cancel()
		ready := backendProbe(probeCtx, transport, target, cfg)
		stats.recordBackendResult(ready)
		if ready {
			monitor.RecordBackendSuccess()
		} else {
			monitor.RecordBackendFailure(r.RemoteAddr, false)
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !ready {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/__pqshield/{$}", func(w http.ResponseWriter, r *http.Request) {
		if !operationalAccessAllowed(r.RemoteAddr, allowedPrefixes) {
			operationalDenied(w)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			monitor.RecordUnexpectedMethod(r.RemoteAddr, r.Method)
		}
		if !requireReadOnlyMethod(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		_, _ = w.Write(dashboardHTML)
	})
	proxyRequest := func(w http.ResponseWriter, r *http.Request) {
		group, pq := groupInfo(r)
		stats.record(group, pq)
		monitor.RecordRequest(r.RemoteAddr, r.Method)
		slog.Info("proxied request", "remote_addr", r.RemoteAddr, "method", r.Method, "key_exchange", group, "pq", pq)
		proxy.ServeHTTP(w, r)
	}
	publicHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Observe the raw escaped path before any routing can canonicalize it.
		monitor.RecordSuspiciousRequest(r.RemoteAddr, r.URL.EscapedPath())
		if !limiter.AllowRequest(r) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			http.Error(w, "request limit exceeded", http.StatusTooManyRequests)
			return
		}
		// ServeMux answers //a//b and /a/../b with a 307 redirect. Send only the
		// reserved operational namespace through it; every application path goes
		// to the backend unchanged, including its escaped form.
		if isOperationalPath(r.URL.Path) {
			if cfg.AdminListen != "" {
				http.NotFound(w, r)
				return
			}
			mux.ServeHTTP(w, r)
			return
		}
		proxyRequest(w, r)
	})
	if cfg.AdminListen == "" {
		return publicHandler, nil, limiter, nil
	}
	adminHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		monitor.RecordSuspiciousRequest(r.RemoteAddr, r.URL.EscapedPath())
		if !isOperationalPath(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
	return publicHandler, adminHandler, limiter, nil
}

// isOperationalPath reports whether the decoded request path belongs to the
// proxy's reserved operational namespace rather than the backend application.
func isOperationalPath(requestPath string) bool {
	return requestPath == "/__pqshield" || strings.HasPrefix(requestPath, "/__pqshield/")
}

// newTLSConfig builds the public-facing TLS settings.
func newTLSConfig(cfg *Config) (*tls.Config, error) {
	return newTLSConfigWithMonitor(cfg, nil)
}

func newTLSConfigWithMonitor(cfg *Config, monitor *SecurityMonitor) (*tls.Config, error) {
	// GetConfigForClient returns this config for every accepted handshake, so the
	// ALPN list must be set here; a clone created by the HTTP server would
	// otherwise be replaced by a copy without ALPN.
	tc := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}}

	switch cfg.Policy {
	case "require_pq":
		tc.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	default:
		tc.CurvePreferences = []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
		}
	}

	var cert tls.Certificate
	var err error
	if cfg.CertFile != "" {
		cert, err = tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	} else {
		slog.Warn("using a self-signed development certificate; configure a trusted certificate for production")
		cert, err = selfSignedCert()
	}
	if err != nil {
		return nil, err
	}
	if err := validateServerCertificate(cert, time.Now()); err != nil {
		return nil, err
	}
	if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil && monitor != nil {
		monitor.SetCertificateSignature(leaf.SignatureAlgorithm.String())
	}
	tc.Certificates = []tls.Certificate{cert}
	if monitor != nil {
		policy := cfg.Policy
		tc.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if policy == "require_pq" && !containsHybridGroup(hello.SupportedCurves) && hello.Conn != nil {
				monitor.MarkPolicyRejection(hello.Conn.RemoteAddr().String(), hello.SupportedCurves)
				return nil, nil
			}
			// GetConfigForClient is not called recursively for this result.
			// Connections are recorded from http.Server.ConnState after the
			// handshake completes, not here.
			return tc, nil
		}
	}
	return tc, nil
}

func containsHybridGroup(groups []tls.CurveID) bool {
	for _, group := range groups {
		if group == tls.X25519MLKEM768 {
			return true
		}
	}
	return false
}

func validateServerCertificate(cert tls.Certificate, now time.Time) error {
	if len(cert.Certificate) == 0 {
		return errors.New("server certificate contains no certificate")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parsing server certificate: %w", err)
	}
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("server certificate is not valid before %s", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return fmt.Errorf("server certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("server certificate does not allow digital signatures")
	}
	if len(leaf.ExtKeyUsage) > 0 || len(leaf.UnknownExtKeyUsage) > 0 {
		serverAuth := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
				serverAuth = true
				break
			}
		}
		if !serverAuth {
			return errors.New("server certificate is not valid for server authentication")
		}
	}
	return nil
}

func serveUntilShutdown(ctx context.Context, srv *http.Server, serve func() error) error {
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- serve()
	}()

	select {
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			_ = srv.Close()
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		err := <-serveErr
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func selfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: "pq-shield-dev"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// decodeConfig parses exactly one JSON object and rejects unknown fields, so a
// misspelled setting cannot be silently ignored and fall back to a default.
func decodeConfig(data []byte, cfg *Config) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(cfg); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) && typeErr.Field != "" {
			// UnmarshalTypeError can include the offending value; report only
			// the field and expected type so configuration data is not echoed.
			return fmt.Errorf("config field %q has the wrong type (want %s)", typeErr.Field, typeErr.Type)
		}
		return fmt.Errorf("parsing config file: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return errors.New("config file must contain exactly one JSON object and no trailing data")
	}
	return nil
}

func loadConfig(configPath string) (*Config, error) {
	cfg := &Config{}
	if configPath != "" {
		// #nosec G304 -- the operator explicitly selects the startup config path.
		data, err := os.ReadFile(configPath)
		if err != nil {
			return nil, err
		}
		if err := decodeConfig(data, cfg); err != nil {
			return nil, err
		}
	}
	if err := applyEnvironment(cfg); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	return cfg, cfg.validate()
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if len(os.Args) > 1 && os.Args[1] == "scan" {
		os.Exit(runScanCommand(os.Args[2:], os.Stdout, os.Stderr, ScanOptions{}))
	}
	configPath := flag.String("config", "", "path to JSON config file (optional)")
	flag.Parse()

	cfg, err := loadConfig(*configPath)
	if err != nil {
		slog.Error("configuration error", "error", err)
		os.Exit(1)
	}

	stats := newStats()
	monitor := NewSecurityMonitor(cfg)
	publicHandler, adminHandler, limiter, err := newHandlers(cfg, stats, monitor)
	if err != nil {
		slog.Error("handler initialization failed", "error", err)
		os.Exit(1)
	}
	tlsCfg, err := newTLSConfigWithMonitor(cfg, monitor)
	if err != nil {
		slog.Error("TLS configuration failed", "error", err)
		os.Exit(1)
	}

	srv := newHTTPServer(cfg.Listen, publicHandler, tlsCfg, monitor, limiter, true)

	target, _ := url.Parse(cfg.Backend) // loadConfig validated this URL.
	slog.Info("PQ Shield listening", "listen", cfg.Listen, "backend", safeBackendAddress(target), "policy", cfg.Policy)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var adminSrv *http.Server
	if adminHandler != nil {
		adminSrv = newHTTPServer(cfg.AdminListen, adminHandler, tlsCfg, monitor, nil, false)
		slog.Info("admin listener configured", "listen", cfg.AdminListen)
	} else {
		slog.Info("dashboard available", "path", "/__pqshield/")
	}
	if err := serveWithOptionalAdmin(ctx, srv, adminSrv); err != nil {
		slog.Error("server stopped with error", "error", err)
		os.Exit(1)
	}
}

func newHTTPServer(addr string, handler http.Handler, tlsCfg *tls.Config, monitor *SecurityMonitor, limiter *IPLimiter, recordConnections bool) *http.Server {
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ErrorLog:          securityServerLogger(monitor),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	if recordConnections {
		srv.ConnState = newTLSConnectionRecorder(monitor)
	}
	if limiter != nil {
		srv.ConnContext = limiter.ConnContext
		previousConnState := srv.ConnState
		srv.ConnState = func(conn net.Conn, state http.ConnState) {
			limiter.ConnState(conn, state)
			if previousConnState != nil {
				previousConnState(conn, state)
			}
		}
	}
	return srv
}

func serveWithOptionalAdmin(ctx context.Context, public, admin *http.Server) error {
	if admin == nil {
		return serveUntilShutdown(ctx, public, func() error {
			return public.ListenAndServeTLS("", "")
		})
	}
	adminListener, err := net.Listen("tcp", admin.Addr)
	if err != nil {
		return fmt.Errorf("admin listener setup: %w", err)
	}

	serveErr := make(chan error, 1)
	adminFailure := make(chan error, 1)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		err := admin.ServeTLS(adminListener, "", "")
		serveErr <- err
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			adminFailure <- err
			cancel()
		}
	}()

	publicErr := serveUntilShutdown(runCtx, public, func() error {
		return public.ListenAndServeTLS("", "")
	})
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutdownCancel()
	if err := admin.Shutdown(shutdownCtx); err != nil {
		_ = admin.Close()
		if publicErr == nil {
			return fmt.Errorf("admin graceful shutdown: %w", err)
		}
	}
	select {
	case adminErr := <-adminFailure:
		if publicErr == nil {
			return adminErr
		}
	default:
	}
	// The Serve goroutine must finish before returning, including when public
	// listener startup failed before the admin listener could be shut down.
	select {
	case <-serveErr:
	case <-time.After(15 * time.Second):
		_ = admin.Close()
	}
	return publicErr
}
