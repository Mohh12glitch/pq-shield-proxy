package main

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func startShield(t *testing.T, policy string) (*httptest.Server, *Stats) {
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
	t.Cleanup(shield.Close)
	return shield, stats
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

func TestDashboardServedAndDoesNotCountAsTraffic(t *testing.T) {
	shield, stats := startShield(t, "allow_classical")
	resp, err := testClient(tls.X25519MLKEM768).Get(shield.URL + "/__pqshield/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Security overview") {
		t.Fatalf("dashboard not served correctly: status %d", resp.StatusCode)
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
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/__pqshield/stats", nil))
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
