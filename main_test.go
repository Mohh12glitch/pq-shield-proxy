package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func startShield(t *testing.T, policy string) (*httptest.Server, *Stats) {
	t.Helper()
	shield, stats, _ := startShieldWithMonitor(t, policy, false)
	return shield, stats
}

func startShieldWithMonitor(t *testing.T, policy string, enableHTTP2 bool) (*httptest.Server, *Stats, *SecurityMonitor) {
	t.Helper()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello from legacy backend; kex="+r.Header.Get("X-PQ-Shield-Group"))
	}))
	t.Cleanup(backend.Close)

	cfg := &Config{Backend: backend.URL, Policy: policy, AllowInsecureBackend: true}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}

	stats := newStats()
	monitor := NewSecurityMonitor(cfg)
	handler, err := newHandler(cfg, stats, monitor)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := newTLSConfigWithMonitor(cfg, monitor)
	if err != nil {
		t.Fatal(err)
	}

	shield := httptest.NewUnstartedServer(handler)
	shield.TLS = tlsCfg
	shield.Config.ErrorLog = securityServerLogger(monitor)
	shield.Config.ConnState = newTLSConnectionRecorder(monitor)
	shield.EnableHTTP2 = enableHTTP2
	shield.StartTLS()
	t.Cleanup(shield.Close)
	return shield, stats, monitor
}

func testClient(curves ...tls.CurveID) *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // Test-only: trust the generated shield certificate.
			CurvePreferences:   curves,
		},
	}}
}

func TestHybridClientGetsPQ(t *testing.T) {
	shield, stats := startShield(t, "allow_classical")
	resp, err := testClient(tls.X25519MLKEM768, tls.X25519).Get(shield.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if got := resp.Header.Get("X-PQ-Shield"); got != "X25519MLKEM768" {
		t.Fatalf("expected X25519MLKEM768, got %q", got)
	}
	if s := stats.snapshot(); s.PQ != 1 || s.Classical != 0 {
		t.Fatalf("bad stats: %+v", s)
	}
}

func TestClassicalClientAllowedWhenPolicyAllows(t *testing.T) {
	shield, stats := startShield(t, "allow_classical")
	resp, err := testClient(tls.X25519).Get(shield.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if got := resp.Header.Get("X-PQ-Shield"); got != "X25519" {
		t.Fatalf("expected X25519, got %q", got)
	}
	if s := stats.snapshot(); s.Classical != 1 || s.PQ != 0 {
		t.Fatalf("bad stats: %+v", s)
	}
}

func TestClassicalClientRejectedWhenPQRequired(t *testing.T) {
	shield, _ := startShield(t, "require_pq")
	if _, err := testClient(tls.X25519).Get(shield.URL); err == nil {
		t.Fatal("classical-only client should have been rejected")
	}
	resp, err := testClient(tls.X25519MLKEM768).Get(shield.URL)
	if err != nil {
		t.Fatalf("hybrid client should be accepted: %v", err)
	}
	resp.Body.Close()
}

func TestLoadConfigRejectsUnknownFieldsAndTrailingData(t *testing.T) {
	writeConfig := func(t *testing.T, name, body string) string {
		t.Helper()
		configPath := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(configPath, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return configPath
	}

	t.Run("unknown field names the typo", func(t *testing.T) {
		configPath := writeConfig(t, "typo.json", `{"backend":"https://backend.example","polcy":"require_pq"}`)
		_, err := loadConfig(configPath)
		if err == nil {
			t.Fatal("misspelled config field was silently ignored")
		}
		if !strings.Contains(err.Error(), "polcy") {
			t.Fatalf("error does not name the bad field: %v", err)
		}
	})

	for name, body := range map[string]string{
		"trailing object":  `{"backend":"https://backend.example","policy":"allow_classical"} {"policy":"require_pq"}`,
		"trailing value":   `{"backend":"https://backend.example","policy":"allow_classical"} true`,
		"trailing garbage": `{"backend":"https://backend.example","policy":"allow_classical"} not-json`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadConfig(writeConfig(t, "trailing.json", body)); err == nil {
				t.Fatal("trailing data after the config object was accepted")
			}
		})
	}
}

func TestExampleConfigurationsLoad(t *testing.T) {
	// Make the example files the only source of configuration.
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "PQSHIELD_") {
			t.Setenv(name, "")
		}
	}
	for _, name := range []string{"config.example.json", "config.development.example.json", "config.production.example.json"} {
		t.Run(name, func(t *testing.T) {
			cfg, err := loadConfig(name)
			if err != nil {
				t.Fatalf("example config does not load: %v", err)
			}
			if cfg.Backend == "" || cfg.Policy == "" {
				t.Fatalf("example config loaded without required settings: %+v", cfg)
			}
		})
	}
}

func TestObservedConnectionsOnlyCountCompletedHandshakes(t *testing.T) {
	t.Run("client rejects the certificate", func(t *testing.T) {
		shield, _, monitor := startShieldWithMonitor(t, "allow_classical", false)
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // Test-only: let the test verify the shield certificate itself.
			CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
			VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
				return errors.New("certificate rejected by test client")
			},
		}}}
		defer client.CloseIdleConnections()
		if _, err := client.Get(shield.URL); err == nil {
			t.Fatal("client should have rejected the shield certificate")
		}
		if got := monitor.Inventory().ObservedConnections; got != 0 {
			t.Fatalf("rejected handshake was counted as an observed connection: %d", got)
		}
	})

	for _, useHTTP2 := range []bool{false, true} {
		name := "HTTP/1.1"
		if useHTTP2 {
			name = "HTTP/2"
		}
		t.Run(name+" reuses one connection and counts it once", func(t *testing.T) {
			shield, _, monitor := startShieldWithMonitor(t, "allow_classical", useHTTP2)
			client := &http.Client{Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: true, // Test-only: trust the generated shield certificate.
					CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
				},
				ForceAttemptHTTP2: useHTTP2,
			}}
			defer client.CloseIdleConnections()
			for request := 0; request < 3; request++ {
				response, err := client.Get(shield.URL + "/")
				if err != nil {
					t.Fatal(err)
				}
				io.Copy(io.Discard, response.Body)
				response.Body.Close()
				if useHTTP2 && response.ProtoMajor != 2 {
					t.Fatalf("expected HTTP/2, got %s", response.Proto)
				}
				if !useHTTP2 && response.ProtoMajor != 1 {
					t.Fatalf("expected HTTP/1.1, got %s", response.Proto)
				}
			}
			inventory := monitor.Inventory()
			if inventory.ObservedConnections != 1 || inventory.HybridConnections != 1 {
				t.Fatalf("connection inventory double-counted a reused connection: %+v", inventory)
			}
		})
	}
}

func TestProxyForwardsRequestPathsUnchanged(t *testing.T) {
	var received []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = append(received, r.RequestURI)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	cfg := &Config{Backend: backend.URL, Policy: "allow_classical", AllowInsecureBackend: true}
	cfg.applyDefaults()
	handler, err := newHandler(cfg, newStats())
	if err != nil {
		t.Fatal(err)
	}
	targets := []string{
		"/a//b",
		"/a/../b",
		"/a/%2e%2e/b",
		"/a%2Fb",
		"/caf%C3%A9?q=1",
		"/healthz",
		"/readyz",
	}
	for _, target := range targets {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, target, nil))
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("%s was rewritten instead of proxied: status %d", target, recorder.Code)
		}
	}
	if strings.Join(received, "\n") != strings.Join(targets, "\n") {
		t.Fatalf("backend request paths changed:\nwant %q\ngot  %q", targets, received)
	}
}

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{name: "invalid policy", cfg: Config{Backend: "https://localhost", Policy: "nonsense"}, want: "policy"},
		{name: "relative backend", cfg: Config{Backend: "/backend"}, want: "absolute URL"},
		{name: "unsupported scheme", cfg: Config{Backend: "ftp://localhost"}, want: "scheme"},
		{name: "missing host", cfg: Config{Backend: "https://"}, want: "absolute URL"},
		{name: "embedded credentials", cfg: Config{Backend: "https://user:pass@example.com"}, want: "credentials"},
		{name: "HTTP not opted in", cfg: Config{Backend: "http://127.0.0.1:5000"}, want: "disabled"},
		{name: "HTTP explicitly opted in", cfg: Config{Backend: "http://127.0.0.1:5000", AllowInsecureBackend: true}, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.applyDefaults()
			err := tt.cfg.validate()
			if tt.want == "" && err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
			if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("expected error containing %q, got %v", tt.want, err)
			}
		})
	}
}

func TestConfigValidationDoesNotEchoMalformedBackendURL(t *testing.T) {
	cfg := &Config{Backend: "https://backend.example/%zz?token=secret-value", Policy: "allow_classical"}
	cfg.applyDefaults()
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected malformed backend URL to fail validation")
	}
	if strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("validation error exposed backend URL data: %v", err)
	}
}

func TestStatsEndpointRejectsNonReadMethods(t *testing.T) {
	shield, _ := startShield(t, "allow_classical")
	req, err := http.NewRequest(http.MethodPost, shield.URL+"/__pqshield/stats", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := testClient(tls.X25519MLKEM768).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Allow"); got != "GET, HEAD" {
		t.Fatalf("expected Allow header, got %q", got)
	}
}

func TestDashboardRejectsMutationsAndSupportsHead(t *testing.T) {
	shield, stats := startShield(t, "allow_classical")
	postReq, err := http.NewRequest(http.MethodPost, shield.URL+"/__pqshield/", strings.NewReader("update"))
	if err != nil {
		t.Fatal(err)
	}
	postResp, err := testClient(tls.X25519MLKEM768).Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected POST to return 405, got %d", postResp.StatusCode)
	}
	if got := postResp.Header.Get("Allow"); got != "GET, HEAD" {
		t.Fatalf("expected Allow header, got %q", got)
	}

	for _, path := range []string{"/__pqshield/", "/__pqshield/stats"} {
		req, err := http.NewRequest(http.MethodHead, shield.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := testClient(tls.X25519MLKEM768).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("HEAD %s: expected 200, got %d", path, resp.StatusCode)
		}
	}
	if got := stats.snapshot().Total; got != 0 {
		t.Fatalf("operational endpoint requests counted as traffic: %d", got)
	}
}

func TestDashboardServedAndDoesNotCountAsTraffic(t *testing.T) {
	shield, stats := startShield(t, "allow_classical")
	resp, err := testClient(tls.X25519MLKEM768).Get(shield.URL + "/__pqshield/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	html := string(body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(html, "Security overview") {
		t.Fatalf("dashboard not served correctly: status %d", resp.StatusCode)
	}
	if !strings.Contains(html, "Loading proxy stats") || !strings.Contains(html, "Hybrid key exchange only: certificates and signatures are still classical") {
		t.Fatal("dashboard is missing loading state or hybrid-key-exchange security boundary")
	}
	if strings.Contains(html, "Quantum-Safe Security") || strings.Contains(html, "QUANTUM SECURE") {
		t.Fatal("dashboard overstates the protection provided by hybrid key exchange")
	}
	if got := resp.Header.Get("Content-Security-Policy"); got == "" {
		t.Fatal("dashboard response is missing Content-Security-Policy")
	}
	if s := stats.snapshot(); s.Total != 0 {
		t.Fatalf("dashboard visits must not count as traffic: %+v", s)
	}
}

func TestStatsSnapshotCopiesMap(t *testing.T) {
	stats := newStats()
	stats.record("X25519MLKEM768", true)
	snapshot := stats.snapshot()
	snapshot.ByGroup["X25519MLKEM768"] = 99
	if got := stats.snapshot().ByGroup["X25519MLKEM768"]; got != 1 {
		t.Fatalf("snapshot modified internal stats: got %d", got)
	}
}

func TestStatsEndpointIncludesSafeSystemInformation(t *testing.T) {
	cfg := &Config{
		Backend: "https://backend.example/internal/path?token=secret-value",
		Policy:  "require_pq",
	}
	stats := newStats()
	handler, err := newHandler(cfg, stats)
	if err != nil {
		t.Fatal(err)
	}

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, operationalRequest(http.MethodGet, "/__pqshield/stats"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recorder.Code)
	}
	var snapshot StatsSnapshot
	if err := json.Unmarshal(recorder.Body.Bytes(), &snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot.Policy != "require_pq" {
		t.Errorf("expected require_pq policy, got %q", snapshot.Policy)
	}
	if snapshot.TLSVersion != "TLS 1.3 minimum" {
		t.Errorf("unexpected TLS version info: %q", snapshot.TLSVersion)
	}
	if snapshot.Backend != "https://backend.example" {
		t.Errorf("backend should expose only scheme and host, got %q", snapshot.Backend)
	}
	if strings.Contains(recorder.Body.String(), "secret-value") || strings.Contains(recorder.Body.String(), "/internal/path") {
		t.Fatal("stats response exposed backend path or query data")
	}
	if snapshot.BackendStatus != "awaiting_request" {
		t.Errorf("expected awaiting_request status before traffic, got %q", snapshot.BackendStatus)
	}

	stats.recordBackendResult(true)
	snapshot = stats.snapshot()
	if snapshot.BackendStatus != "connected" || snapshot.BackendCheckedAt.IsZero() {
		t.Errorf("expected a timestamped successful backend result, got %+v", snapshot)
	}
	stats.recordBackendResult(false)
	if got := stats.snapshot().BackendStatus; got != "unavailable" {
		t.Errorf("expected unavailable backend status, got %q", got)
	}
}

func TestProxyReplacesClientForwardingHeaders(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"forwarded":         r.Header.Get("Forwarded"),
			"x_forwarded_for":   r.Header.Get("X-Forwarded-For"),
			"x_forwarded_host":  r.Header.Get("X-Forwarded-Host"),
			"x_forwarded_proto": r.Header.Get("X-Forwarded-Proto"),
			"x_forwarded_port":  r.Header.Get("X-Forwarded-Port"),
			"x_real_ip":         r.Header.Get("X-Real-IP"),
			"pq_group":          r.Header.Get("X-PQ-Shield-Group"),
			"pq_flag":           r.Header.Get("X-PQ-Shield-PQ"),
		})
	}))
	defer backend.Close()

	cfg := &Config{Backend: backend.URL, Policy: "allow_classical", AllowInsecureBackend: true}
	stats := newStats()
	handler, err := newHandler(cfg, stats)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://public.example/resource", nil)
	req.RemoteAddr = "192.0.2.44:1234"
	for header, value := range map[string]string{
		"Forwarded":         "for=203.0.113.80;proto=https",
		"X-Forwarded-For":   "203.0.113.80",
		"X-Forwarded-Host":  "attacker.example",
		"X-Forwarded-Proto": "https",
		"X-Forwarded-Port":  "443",
		"X-Real-IP":         "203.0.113.80",
		"X-PQ-Shield-Group": "X25519MLKEM768",
		"X-PQ-Shield-PQ":    "true",
	} {
		req.Header.Set(header, value)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", recorder.Code, recorder.Body.String())
	}
	var got map[string]string
	if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["forwarded"] != "" || got["x_real_ip"] != "" || got["x_forwarded_port"] != "" {
		t.Fatalf("client forwarding metadata reached backend: %+v", got)
	}
	if got["x_forwarded_for"] != "192.0.2.44" || got["x_forwarded_host"] != "public.example" || got["x_forwarded_proto"] != "http" {
		t.Fatalf("proxy forwarding metadata is incorrect: %+v", got)
	}
	if got["pq_group"] != "none" || got["pq_flag"] != "false" {
		t.Fatalf("client PQ metadata reached backend: %+v", got)
	}
}

func TestBackendErrorsDoNotLogURLsOrRequestPaths(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	backendURL := backend.URL
	backend.Close()

	cfg := &Config{
		Backend:              backendURL + "/private?credential=backend-secret",
		Policy:               "allow_classical",
		AllowInsecureBackend: true,
	}
	handler, err := newHandler(cfg, newStats())
	if err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	oldLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(oldLogger)

	req := httptest.NewRequest(http.MethodGet, "http://public.example/private/path?token=request-secret", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", recorder.Code)
	}
	for _, secret := range []string{"backend-secret", "request-secret", "/private/path"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("server log exposed %q: %s", secret, logs.String())
		}
	}
}

func TestHTTPSBackendCertificateVerificationRemainsEnabled(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()

	handler, err := newHandler(&Config{Backend: backend.URL, Policy: "allow_classical"}, newStats())
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://proxy.example/", nil))
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("untrusted HTTPS backend certificate should fail, got status %d", recorder.Code)
	}
}

func TestPreserveHostControlsUpstreamHostHeader(t *testing.T) {
	for _, preserve := range []bool{false, true} {
		name := "default replaces host"
		if preserve {
			name = "preserve_host keeps the client host"
		}
		t.Run(name, func(t *testing.T) {
			var upstreamHost string
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamHost = r.Host
				w.WriteHeader(http.StatusNoContent)
			}))
			defer backend.Close()
			backendAddress := strings.TrimPrefix(backend.URL, "http://")

			cfg := &Config{
				Backend:                 backend.URL,
				Policy:                  "allow_classical",
				AllowInsecureBackend:    true,
				PreserveHost:            preserve,
				OperationalAllowedCIDRs: []string{"127.0.0.1/32"},
			}
			cfg.applyDefaults()
			handler, err := newHandler(cfg, newStats())
			if err != nil {
				t.Fatal(err)
			}

			req := httptest.NewRequest(http.MethodGet, "http://public.example/", nil)
			req.Host = "public.example"
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)
			if recorder.Code != http.StatusNoContent {
				t.Fatalf("proxy request failed: %d", recorder.Code)
			}
			if preserve && upstreamHost != "public.example" {
				t.Fatalf("backend did not receive the client Host: %q", upstreamHost)
			}
			if !preserve && upstreamHost != backendAddress {
				t.Fatalf("backend should receive its own address by default, got %q", upstreamHost)
			}
		})
	}
}

func TestPreserveHostDoesNotChangeBackendTLSVerification(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "backend saw host "+r.Host)
	}))
	defer backend.Close()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: backend.Certificate().Raw})
	caPath := filepath.Join(t.TempDir(), "backend-ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}

	// The certificate is valid for the backend URL's address (127.0.0.1), not
	// for the preserved Host. Verification must use the backend URL so this
	// succeeds; if it used the preserved Host it would fail the hostname check.
	handler, err := newHandler(&Config{
		Backend:       backend.URL,
		BackendCAFile: caPath,
		Policy:        "allow_classical",
		PreserveHost:  true,
	}, newStats())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://public.example/", nil)
	req.Host = "public.example"
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("trusted HTTPS backend failed with preserve_host: %d", recorder.Code)
	}
	if got := recorder.Body.String(); got != "backend saw host public.example" {
		t.Fatalf("unexpected backend response: %q", got)
	}

	// Without a trusted CA the same request must still fail, proving
	// preserve_host does not disable certificate verification.
	untrusted, err := newHandler(&Config{
		Backend:      backend.URL,
		Policy:       "allow_classical",
		PreserveHost: true,
	}, newStats())
	if err != nil {
		t.Fatal(err)
	}
	untrustedRecorder := httptest.NewRecorder()
	untrusted.ServeHTTP(untrustedRecorder, httptest.NewRequest(http.MethodGet, "http://public.example/", nil))
	if untrustedRecorder.Code != http.StatusBadGateway {
		t.Fatalf("untrusted backend certificate should fail, got %d", untrustedRecorder.Code)
	}
}

func TestServerErrorLogKeepsDetailWithLengthLimit(t *testing.T) {
	var logs strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	writer := handshakeLogWriter{monitor: NewSecurityMonitor(testMonitorConfig())}
	panicLine := "http: panic serving 127.0.0.1:4567: runtime error: boom\n\ngoroutine 42 [running]:\nmain.handler(0x1)\n\t/srv/app/main.go:99 +0x1"
	if _, err := writer.Write([]byte(panicLine + "\n")); err != nil {
		t.Fatal(err)
	}
	output := logs.String()
	for _, want := range []string{"runtime error: boom", "main.handler", "goroutine 42"} {
		if !strings.Contains(output, want) {
			t.Fatalf("server error log dropped %q: %s", want, output)
		}
	}
	if strings.Contains(output, "HTTP server reported an internal error") {
		t.Fatalf("server error was replaced with the generic message: %s", output)
	}

	logs.Reset()
	writer.Write([]byte("http: response write error: " + strings.Repeat("x", 5000) + "\n"))
	output = logs.String()
	if !strings.Contains(output, "truncated") {
		t.Fatalf("long server error was not marked as truncated: %s", output)
	}
	if strings.Contains(output, strings.Repeat("x", 2000)) {
		t.Fatal("long server error was logged without a length limit")
	}
}

func TestServerErrorLogKeepsHandshakeErrorDetail(t *testing.T) {
	var logs strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	monitor := NewSecurityMonitor(testMonitorConfig())
	writer := handshakeLogWriter{monitor: monitor}
	writer.Write([]byte("http: TLS handshake error from 192.0.2.55:4321: remote error: tls: bad certificate\n"))
	if got := monitor.Inventory().HandshakeFailures; got != 1 {
		t.Fatalf("handshake failure was not counted: %d", got)
	}
	if got := logs.String(); !strings.Contains(got, "remote error: tls: bad certificate") {
		t.Fatalf("handshake error detail was dropped: %s", got)
	}
}

func makeTestKeyPair(t *testing.T, notBefore, notAfter time.Time) ([]byte, []byte) {
	return makeTestKeyPairWithUsage(t, notBefore, notAfter, x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
}

func makeTestKeyPairWithUsage(t *testing.T, notBefore, notAfter time.Time, keyUsage x509.KeyUsage, extendedKeyUsage []x509.ExtKeyUsage) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     keyUsage,
		ExtKeyUsage:  extendedKeyUsage,
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func writeKeyPair(t *testing.T, certPEM, keyPEM []byte) (string, string) {
	t.Helper()
	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestTLSCertificateLoadingAndValidity(t *testing.T) {
	now := time.Now()
	validCert, validKey := makeTestKeyPair(t, now.Add(-time.Hour), now.Add(time.Hour))
	certPath, keyPath := writeKeyPair(t, validCert, validKey)
	cfg := &Config{Policy: "allow_classical", CertFile: certPath, KeyFile: keyPath}
	cfg.applyDefaults()
	tlsConfig, err := newTLSConfig(cfg)
	if err != nil {
		t.Fatalf("valid key pair should load: %v", err)
	}
	if tlsConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 minimum, got %x", tlsConfig.MinVersion)
	}

	_, otherKey := makeTestKeyPair(t, now.Add(-time.Hour), now.Add(time.Hour))
	certPath, keyPath = writeKeyPair(t, validCert, otherKey)
	cfg.CertFile, cfg.KeyFile = certPath, keyPath
	if _, err := newTLSConfig(cfg); err == nil {
		t.Fatal("mismatched certificate and private key should fail")
	}

	expiredCert, expiredKey := makeTestKeyPair(t, now.Add(-2*time.Hour), now.Add(-time.Hour))
	certPath, keyPath = writeKeyPair(t, expiredCert, expiredKey)
	cfg.CertFile, cfg.KeyFile = certPath, keyPath
	if _, err := newTLSConfig(cfg); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expired certificate error, got %v", err)
	}

	futureCert, futureKey := makeTestKeyPair(t, now.Add(time.Hour), now.Add(2*time.Hour))
	certPath, keyPath = writeKeyPair(t, futureCert, futureKey)
	cfg.CertFile, cfg.KeyFile = certPath, keyPath
	if _, err := newTLSConfig(cfg); err == nil || !strings.Contains(err.Error(), "not valid") {
		t.Fatalf("expected not-yet-valid certificate error, got %v", err)
	}

	invalidUsageCases := []struct {
		name          string
		keyUsage      x509.KeyUsage
		extendedUsage []x509.ExtKeyUsage
		want          string
	}{
		{name: "no digital signature usage", keyUsage: x509.KeyUsageKeyEncipherment, extendedUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, want: "digital signatures"},
		{name: "client-only extended usage", keyUsage: x509.KeyUsageDigitalSignature, extendedUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, want: "server authentication"},
	}
	for _, tc := range invalidUsageCases {
		t.Run(tc.name, func(t *testing.T) {
			certPEM, keyPEM := makeTestKeyPairWithUsage(t, now.Add(-time.Hour), now.Add(time.Hour), tc.keyUsage, tc.extendedUsage)
			certPath, keyPath := writeKeyPair(t, certPEM, keyPEM)
			cfg.CertFile, cfg.KeyFile = certPath, keyPath
			if _, err := newTLSConfig(cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected certificate usage error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestServeUntilShutdownDrainsServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveUntilShutdown(ctx, srv, func() error { return srv.Serve(listener) })
	}()

	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, requestErr := client.Get("http://" + listener.Addr().String())
		if requestErr == nil {
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("server did not start: %v", requestErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("graceful shutdown failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not shut down")
	}
	client.CloseIdleConnections()
}

func TestHealthAndReadinessEndpoints(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" || r.Method != http.MethodGet {
			http.Error(w, "wrong probe", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	cfg := &Config{Backend: backend.URL, Policy: "allow_classical", AllowInsecureBackend: true, HealthCheckPath: "/health", HealthCheckMethod: http.MethodGet}
	cfg.applyDefaults()
	stats := newStats()
	handler, err := newHandler(cfg, stats)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/__pqshield/healthz", "/__pqshield/readyz"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, operationalRequest(http.MethodGet, path))
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("%s returned %d, want 204", path, recorder.Code)
		}
	}
	if got := stats.snapshot().Total; got != 0 {
		t.Fatalf("operational probes counted as proxied requests: %d", got)
	}
	if got := stats.snapshot().BackendStatus; got != "connected" {
		t.Fatalf("readiness probe did not update backend status: %q", got)
	}

	backend.Close()
	ready := httptest.NewRecorder()
	handler.ServeHTTP(ready, operationalRequest(http.MethodGet, "/__pqshield/readyz"))
	if ready.Code != http.StatusServiceUnavailable || !strings.Contains(ready.Body.String(), "not ready") {
		t.Fatalf("unavailable backend readiness response: %d %q", ready.Code, ready.Body.String())
	}
	live := httptest.NewRecorder()
	handler.ServeHTTP(live, operationalRequest(http.MethodGet, "/__pqshield/healthz"))
	if live.Code != http.StatusNoContent {
		t.Fatalf("liveness should not depend on backend: got %d", live.Code)
	}
}

func TestBackendHealthPathsAreForwardedNotIntercepted(t *testing.T) {
	var paths []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	cfg := &Config{Backend: backend.URL, Policy: "allow_classical", AllowInsecureBackend: true, OperationalAllowedCIDRs: []string{"127.0.0.1/32"}}
	cfg.applyDefaults()
	stats := newStats()
	handler, err := newHandler(cfg, stats)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/healthz", "/readyz"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		// A source outside operational_allowed_cidrs must still reach the app.
		req.RemoteAddr = "192.0.2.77:4444"
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("%s was intercepted instead of proxied: status %d", path, recorder.Code)
		}
	}
	if strings.Join(paths, ",") != "/healthz,/readyz" {
		t.Fatalf("backend did not receive the application health paths: %v", paths)
	}
	if got := stats.snapshot().Total; got != 2 {
		t.Fatalf("proxied health requests were not counted as traffic: %d", got)
	}
}

func TestTrustedHTTPSBackendAndActiveProbe(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = io.WriteString(w, "legacy application response")
	}))
	defer backend.Close()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: backend.Certificate().Raw})
	caPath := filepath.Join(t.TempDir(), "backend-ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Backend: backend.URL, BackendCAFile: caPath, Policy: "allow_classical", HealthCheckPath: "/health"}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	handler, err := newHandler(cfg, newStats())
	if err != nil {
		t.Fatal(err)
	}
	ready := httptest.NewRecorder()
	handler.ServeHTTP(ready, operationalRequest(http.MethodGet, "/__pqshield/readyz"))
	if ready.Code != http.StatusNoContent {
		t.Fatalf("trusted HTTPS readiness probe failed: %d %q", ready.Code, ready.Body.String())
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusOK || response.Body.String() != "legacy application response" {
		t.Fatalf("trusted HTTPS backend proxy response: %d %q", response.Code, response.Body.String())
	}
}

func operationalRequest(method, target string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = "127.0.0.1:12345"
	return req
}

func TestBackendTimeoutAndUnavailable(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	cfg := &Config{Backend: backend.URL, Policy: "allow_classical", AllowInsecureBackend: true, BackendResponseHeaderTimeout: "20ms"}
	cfg.applyDefaults()
	handler, err := newHandler(cfg, newStats())
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusBadGateway {
		t.Fatalf("backend response timeout returned %d, want 502", response.Code)
	}
	backend.Close()
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusBadGateway {
		t.Fatalf("unavailable backend returned %d, want 502", response.Code)
	}
}

func TestLargeRequestResponseAndConcurrentClients(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, r.Body)
	}))
	defer backend.Close()
	cfg := &Config{Backend: backend.URL, Policy: "allow_classical", AllowInsecureBackend: true}
	cfg.applyDefaults()
	stats := newStats()
	handler, err := newHandler(cfg, stats)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := newTLSConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	shield := httptest.NewUnstartedServer(handler)
	shield.TLS = tlsCfg
	shield.StartTLS()
	defer shield.Close()
	client := testClient(tls.X25519MLKEM768, tls.X25519)
	defer client.CloseIdleConnections()
	body := strings.Repeat("pq-shield", 512*1024)
	response, err := client.Post(shield.URL+"/large", "text/plain", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	responseBody, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK || string(responseBody) != body {
		t.Fatalf("large request/response was not preserved: status=%d bytes=%d err=%v", response.StatusCode, len(responseBody), readErr)
	}
	const clients = 40
	var wg sync.WaitGroup
	errCh := make(chan error, clients)
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, requestErr := client.Get(shield.URL + "/")
			if requestErr != nil {
				errCh <- requestErr
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("concurrent response status %d", resp.StatusCode)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for requestErr := range errCh {
		t.Error(requestErr)
	}
	if got := stats.snapshot().Total; got != clients+1 {
		t.Fatalf("stats lost concurrent traffic: got %d, want %d", got, clients+1)
	}
	statsResponse, err := client.Get(shield.URL + "/__pqshield/stats")
	if err != nil {
		t.Fatal(err)
	}
	defer statsResponse.Body.Close()
	var snapshot StatsSnapshot
	if err := json.NewDecoder(statsResponse.Body).Decode(&snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot.Total != clients+1 || snapshot.PQ != clients+1 || snapshot.Classical != 0 {
		t.Fatalf("live dashboard statistics are inaccurate: %+v", snapshot)
	}
}

func TestEnvironmentConfigurationAndProbeValidation(t *testing.T) {
	t.Setenv("PQSHIELD_LISTEN", "127.0.0.1:9443")
	t.Setenv("PQSHIELD_BACKEND", "https://example.invalid")
	t.Setenv("PQSHIELD_POLICY", "require_pq")
	t.Setenv("PQSHIELD_HEALTH_CHECK_METHOD", "get")
	t.Setenv("PQSHIELD_HEALTH_CHECK_PATH", "/ready")
	t.Setenv("PQSHIELD_ALLOW_INSECURE_BACKEND", "false")
	t.Setenv("PQSHIELD_OPERATIONAL_ALLOWED_CIDRS", "127.0.0.1/32, 192.0.2.0/24")
	t.Setenv("PQSHIELD_SECURITY_EVENT_MAX", "750")
	t.Setenv("PQSHIELD_FAILED_REQUEST_THRESHOLD", "4")
	t.Setenv("PQSHIELD_BACKEND_MAX_CONNS_PER_HOST", "96")
	t.Setenv("PQSHIELD_BACKEND_MAX_IDLE_CONNS_PER_HOST", "24")
	t.Setenv("PQSHIELD_PRESERVE_HOST", "true")
	t.Setenv("PQSHIELD_RATE_LIMIT_REQUESTS", "30")
	t.Setenv("PQSHIELD_RATE_LIMIT_WINDOW", "15s")
	t.Setenv("PQSHIELD_MAX_CONCURRENT_CONNECTIONS_PER_IP", "4")
	cfg, err := loadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:9443" || cfg.Policy != "require_pq" || cfg.HealthCheckMethod != http.MethodGet || cfg.HealthCheckPath != "/ready" {
		t.Fatalf("environment config was not applied: %+v", cfg)
	}
	if cfg.SecurityEventMax != 750 || cfg.FailedRequestThreshold != 4 || len(cfg.OperationalAllowedCIDRs) != 2 {
		t.Fatalf("monitoring environment config was not applied: %+v", cfg)
	}
	if cfg.BackendMaxConnsPerHost != 96 || cfg.BackendMaxIdleConnsPerHost != 24 {
		t.Fatalf("backend pool environment config was not applied: max=%d idle=%d", cfg.BackendMaxConnsPerHost, cfg.BackendMaxIdleConnsPerHost)
	}
	if !cfg.PreserveHost {
		t.Fatal("PQSHIELD_PRESERVE_HOST was not applied")
	}
	if cfg.RateLimitRequests != 30 || cfg.RateLimitWindow != "15s" || cfg.MaxConcurrentConnectionsPerIP != 4 {
		t.Fatalf("inbound limit environment settings were not applied: requests=%d window=%s connections=%d", cfg.RateLimitRequests, cfg.RateLimitWindow, cfg.MaxConcurrentConnectionsPerIP)
	}
	for _, probePath := range []string{"https://evil.invalid/", "//evil.invalid", "/health?secret=yes", "/health#fragment"} {
		bad := *cfg
		bad.HealthCheckPath = probePath
		if err := bad.validate(); err == nil {
			t.Errorf("accepted unsafe health probe path %q", probePath)
		}
	}
	badCIDR := *cfg
	badCIDR.OperationalAllowedCIDRs = []string{"not-a-cidr"}
	if err := badCIDR.validate(); err == nil {
		t.Fatal("accepted invalid operational CIDR")
	}
}

func TestAdminListenConfiguration(t *testing.T) {
	cfg := &Config{}
	cfg.applyDefaults()
	if cfg.AdminListen != "" {
		t.Fatalf("admin_listen default must disable the admin listener, got %q", cfg.AdminListen)
	}

	t.Setenv("PQSHIELD_ADMIN_LISTEN", "127.0.0.1:9444")
	loaded, err := loadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AdminListen != "127.0.0.1:9444" {
		t.Fatalf("admin_listen environment override was not applied: %q", loaded.AdminListen)
	}
}

func TestSeparateAdminListenerKeepsOperationalRoutesOffPublicListener(t *testing.T) {
	cfg := &Config{Backend: "http://127.0.0.1:1", AllowInsecureBackend: true, AdminListen: "127.0.0.1:0"}
	cfg.applyDefaults()
	stats := newStats()
	monitor := NewSecurityMonitor(cfg)
	publicHandler, adminHandler, _, err := newHandlers(cfg, stats, monitor)
	if err != nil {
		t.Fatal(err)
	}
	if adminHandler == nil {
		t.Fatal("admin handler was not created when admin_listen is set")
	}

	serve := func(handler http.Handler, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://example.test"+path, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder
	}
	for _, path := range []string{"/__pqshield/", "/__pqshield/stats", "/__pqshield/healthz", "/__pqshield/readyz", "/__pqshield/metrics", "/__pqshield/security/summary"} {
		resp := serve(publicHandler, path)
		if resp.Code != http.StatusNotFound {
			t.Errorf("public route %s status = %d, want 404", path, resp.Code)
		}
	}
	if response := serve(publicHandler, "/ordinary"); response.Code != http.StatusBadGateway {
		t.Fatalf("public application route was not sent to the backend proxy: status=%d", response.Code)
	}

	for _, path := range []string{"/__pqshield/", "/__pqshield/stats", "/__pqshield/healthz", "/__pqshield/readyz", "/__pqshield/metrics", "/__pqshield/security/summary"} {
		resp := serve(adminHandler, path)
		if resp.Code == http.StatusNotFound || resp.Code == http.StatusBadGateway {
			t.Errorf("admin route %s was not served: status %d", path, resp.Code)
		}
	}
	if response := serve(adminHandler, "/ordinary"); response.Code != http.StatusNotFound {
		t.Fatalf("admin listener served non-operational path with status %d", response.Code)
	}
	deniedRequest := httptest.NewRequest(http.MethodGet, "https://example.test/__pqshield/stats", nil)
	deniedRequest.RemoteAddr = "192.0.2.10:12345"
	deniedResponse := httptest.NewRecorder()
	adminHandler.ServeHTTP(deniedResponse, deniedRequest)
	if deniedResponse.Code != http.StatusForbidden {
		t.Fatalf("admin CIDR check status = %d, want 403", deniedResponse.Code)
	}
}

func TestAdminServerUsesTLS13CertificateWithoutPublicConnectionRecorder(t *testing.T) {
	cfg := &Config{Backend: "http://127.0.0.1:1", AllowInsecureBackend: true, AdminListen: "127.0.0.1:0"}
	cfg.applyDefaults()
	monitor := NewSecurityMonitor(cfg)
	publicHandler, adminHandler, limiter, err := newHandlers(cfg, newStats(), monitor)
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := newTLSConfigWithMonitor(cfg, monitor)
	if err != nil {
		t.Fatal(err)
	}
	public := newHTTPServer(":8443", publicHandler, tlsConfig, monitor, limiter, true)
	admin := newHTTPServer(":9443", adminHandler, tlsConfig, monitor, nil, false)
	if public.ConnState == nil {
		t.Fatal("public server must record completed TLS connections")
	}
	if admin.ConnState != nil {
		t.Fatal("admin TLS connections must not enter public connection counters")
	}
	if admin.TLSConfig != tlsConfig || admin.TLSConfig.MinVersion != tls.VersionTLS13 {
		t.Fatal("admin server must reuse the listener certificate and require TLS 1.3")
	}

	server := httptest.NewUnstartedServer(adminHandler)
	server.TLS = tlsConfig
	server.Config.ConnState = admin.ConnState
	server.StartTLS()
	defer server.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, // Test-only: trust the generated development certificate.
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
	}}}
	response, err := client.Get(server.URL + "/__pqshield/healthz")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent || response.TLS == nil || response.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("admin listener did not serve over TLS 1.3: status=%d tls=%v", response.StatusCode, response.TLS)
	}
	if got := monitor.Inventory().ObservedConnections; got != 0 {
		t.Fatalf("admin TLS connection entered public inventory: %d", got)
	}
	oldTLSClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, // Test-only: the handshake should fail before certificate validation.
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12,
	}}}
	if _, err := oldTLSClient.Get(server.URL + "/__pqshield/healthz"); err == nil {
		t.Fatal("admin listener accepted TLS 1.2")
	}
}

func TestPrometheusMetricsAreCIDRProtectedAndHaveNoLabels(t *testing.T) {
	stats := newStats()
	stats.record("X25519MLKEM768", true)
	monitor := NewSecurityMonitor(&Config{})
	monitor.RecordTLSConnection("192.0.2.99:4567", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768})
	handler := metricsHandler(stats, monitor, operationalPrefixes([]string{"127.0.0.1/32"}))
	request := httptest.NewRequest(http.MethodGet, "https://example.test/__pqshield/metrics", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", response.Code)
	}
	if got := response.Header().Get("Content-Type"); got != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("metrics content type = %q", got)
	}
	body := response.Body.String()
	for _, want := range []string{
		"# TYPE pq_shield_http_requests_total counter",
		"pq_shield_http_requests_total 1",
		"pq_shield_hybrid_tls_connections_total 1",
		"pq_shield_backend_up 0",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics response missing %q", want)
		}
	}
	if strings.Contains(body, "{") || strings.Contains(body, "192.0.2.99") || strings.Contains(body, "example.test") {
		t.Fatal("metrics included labels or request source/URL data")
	}

	request.RemoteAddr = "192.0.2.1:12345"
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, request)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("metrics CIDR check status = %d, want 403", denied.Code)
	}
}
