package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// startShield launches a fake legacy backend and the shield in front of it.
func startShield(t *testing.T, policy string) (*httptest.Server, *Stats) {
	t.Helper()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello from legacy backend; kex="+r.Header.Get("X-PQ-Shield-Group"))
	}))
	t.Cleanup(backend.Close)

	cfg := &Config{Backend: backend.URL, Policy: policy}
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

func client(curves ...tls.CurveID) *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, CurvePreferences: curves},
	}}
}

func TestHybridClientGetsPQ(t *testing.T) {
	shield, stats := startShield(t, "allow_classical")
	resp, err := client(tls.X25519MLKEM768, tls.X25519).Get(shield.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if got := resp.Header.Get("X-PQ-Shield"); got != "X25519MLKEM768" {
		t.Fatalf("expected X25519MLKEM768, got %q", got)
	}
	t.Logf("backend saw: %s", body)
	if s := stats.snapshot(); s.PQ != 1 || s.Classical != 0 {
		t.Fatalf("bad stats: %+v", s)
	}
}

func TestClassicalClientAllowedWhenPolicyAllows(t *testing.T) {
	shield, stats := startShield(t, "allow_classical")
	resp, err := client(tls.X25519).Get(shield.URL)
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
	if _, err := client(tls.X25519).Get(shield.URL); err == nil {
		t.Fatal("classical-only client should have been rejected")
	}
	resp, err := client(tls.X25519MLKEM768).Get(shield.URL)
	if err != nil {
		t.Fatalf("hybrid client should be accepted: %v", err)
	}
	resp.Body.Close()
}

func TestConfigValidation(t *testing.T) {
	bad := &Config{Policy: "nonsense"}
	bad.applyDefaults()
	if bad.validate() == nil {
		t.Fatal("expected error for bad policy")
	}
}

func TestDashboardServed(t *testing.T) {
	shield, stats := startShield(t, "allow_classical")
	resp, err := client(tls.X25519MLKEM768).Get(shield.URL + "/__pqshield/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "PQ Shield Dashboard") {
		t.Fatalf("dashboard not served correctly: status %d", resp.StatusCode)
	}
	if s := stats.snapshot(); s.Total != 0 {
		t.Fatalf("dashboard visits must not count as traffic: %+v", s)
	}
}
