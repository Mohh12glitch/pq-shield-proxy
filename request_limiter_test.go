package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIPLimiterRateLimitAndWindowReset(t *testing.T) {
	limiter := &IPLimiter{
		requestsPerWindow: 2,
		window:            10 * time.Second,
		states:            make(map[string]*ipLimitState),
		connections:       make(map[net.Conn]string),
	}
	request := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	request.RemoteAddr = "192.0.2.10:1234"
	start := time.Unix(100, 0)
	if !limiter.AllowRequestAt(request, start) || !limiter.AllowRequestAt(request, start.Add(time.Second)) {
		t.Fatal("requests under the configured rate limit were rejected")
	}
	if limiter.AllowRequestAt(request, start.Add(2*time.Second)) {
		t.Fatal("request above the configured rate limit was accepted")
	}
	if !limiter.AllowRequestAt(request, start.Add(10*time.Second)) {
		t.Fatal("request was rejected after the rate window reset")
	}
}

func TestPerIPLimitsDefaultOffAndValidateBounds(t *testing.T) {
	cfg := &Config{}
	cfg.applyDefaults()
	if cfg.RateLimitRequests != 0 || cfg.MaxConcurrentConnectionsPerIP != 0 || newIPLimiter(cfg) != nil {
		t.Fatal("optional per-IP limits must be disabled by default")
	}
	if err := cfg.validate(); err != nil {
		t.Fatalf("default configuration is invalid: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"negative rate":         func(c *Config) { c.RateLimitRequests = -1 },
		"excessive rate":        func(c *Config) { c.RateLimitRequests = 1_000_001 },
		"negative connections":  func(c *Config) { c.MaxConcurrentConnectionsPerIP = -1 },
		"excessive connections": func(c *Config) { c.MaxConcurrentConnectionsPerIP = 100_001 },
		"excessive window":      func(c *Config) { c.RateLimitWindow = "2h" },
	} {
		bad := *cfg
		mutate(&bad)
		if err := bad.validate(); err == nil {
			t.Errorf("accepted invalid %s setting", name)
		}
	}
}

func TestIPLimiterBoundsPerIPState(t *testing.T) {
	now := time.Now()
	limiter := &IPLimiter{
		requestsPerWindow: 1,
		window:            time.Minute,
		states:            make(map[string]*ipLimitState, maxIPLimitEntries),
		connections:       make(map[net.Conn]string),
	}
	for i := 0; i < maxIPLimitEntries; i++ {
		limiter.states[fmt.Sprintf("192.0.%d.%d", i/256, i%256)] = &ipLimitState{lastSeen: now}
	}
	request := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	request.RemoteAddr = "198.51.100.1:1234"
	if limiter.AllowRequestAt(request, now) {
		t.Fatal("new source was accepted after the bounded state table filled")
	}
	if got := len(limiter.states); got != maxIPLimitEntries {
		t.Fatalf("IP state exceeded its bound: got %d entries", got)
	}
}

func TestIPLimiterConcurrentConnectionAdmission(t *testing.T) {
	cfg := &Config{
		Backend:                       "http://127.0.0.1:1",
		AllowInsecureBackend:          true,
		MaxConcurrentConnectionsPerIP: 1,
	}
	cfg.applyDefaults()
	publicHandler, _, limiter, err := newHandlers(cfg, newStats())
	if err != nil {
		t.Fatal(err)
	}
	server := newHTTPServer(":8443", http.NotFoundHandler(), nil, nil, limiter, false)
	if server.ConnContext == nil || server.ConnState == nil {
		t.Fatal("public server did not install the connection admission callbacks")
	}
	first, firstPeer := net.Pipe()
	defer firstPeer.Close()
	firstConn := fixedRemoteConn{Conn: first, addr: fixedRemoteAddr("192.0.2.40:1000")}
	firstContext := limiter.ConnContext(context.Background(), firstConn)
	firstRequest := httptest.NewRequest(http.MethodGet, "https://example.test/", nil).WithContext(firstContext)
	firstRequest.RemoteAddr = "192.0.2.40:1000"
	if !limiter.AllowRequest(firstRequest) {
		t.Fatal("first concurrent connection was not admitted")
	}
	firstResponse := httptest.NewRecorder()
	publicHandler.ServeHTTP(firstResponse, firstRequest)
	if firstResponse.Code != http.StatusBadGateway {
		t.Fatalf("admitted request did not reach the backend proxy: status=%d", firstResponse.Code)
	}

	second, secondPeer := net.Pipe()
	defer secondPeer.Close()
	secondConn := fixedRemoteConn{Conn: second, addr: fixedRemoteAddr("192.0.2.40:1001")}
	secondContext := limiter.ConnContext(context.Background(), secondConn)
	secondRequest := httptest.NewRequest(http.MethodGet, "https://example.test/", nil).WithContext(secondContext)
	secondRequest.RemoteAddr = "192.0.2.40:1001"
	if limiter.AllowRequest(secondRequest) {
		t.Fatal("connection above the per-IP concurrency limit was admitted")
	}
	secondResponse := httptest.NewRecorder()
	publicHandler.ServeHTTP(secondResponse, secondRequest)
	if secondResponse.Code != http.StatusTooManyRequests {
		t.Fatalf("connection above the per-IP limit status=%d, want 429", secondResponse.Code)
	}

	limiter.ConnState(firstConn, http.StateClosed)
	third, thirdPeer := net.Pipe()
	defer thirdPeer.Close()
	thirdConn := fixedRemoteConn{Conn: third, addr: fixedRemoteAddr("192.0.2.40:1002")}
	thirdContext := limiter.ConnContext(context.Background(), thirdConn)
	thirdRequest := httptest.NewRequest(http.MethodGet, "https://example.test/", nil).WithContext(thirdContext)
	thirdRequest.RemoteAddr = "192.0.2.40:1002"
	if !limiter.AllowRequest(thirdRequest) {
		t.Fatal("connection was not admitted after the prior connection closed")
	}
	limiter.ConnState(thirdConn, http.StateClosed)
}

func TestPublicHandlerReturns429AfterPerIPRateLimit(t *testing.T) {
	cfg := &Config{Backend: "http://127.0.0.1:1", AllowInsecureBackend: true, RateLimitRequests: 1}
	cfg.applyDefaults()
	public, _, _, err := newHandlers(cfg, newStats())
	if err != nil {
		t.Fatal(err)
	}
	serve := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "https://example.test/application", nil)
		request.RemoteAddr = "192.0.2.50:1234"
		recorder := httptest.NewRecorder()
		public.ServeHTTP(recorder, request)
		return recorder
	}
	if got := serve().Code; got != http.StatusBadGateway {
		t.Fatalf("first request was not allowed through to the backend: status %d", got)
	}
	limited := serve()
	if limited.Code != http.StatusTooManyRequests {
		t.Fatalf("over-limit request status = %d, want 429", limited.Code)
	}
	if limited.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("429 response is missing no-store")
	}
}

type fixedRemoteConn struct {
	net.Conn
	addr net.Addr
}

func (c fixedRemoteConn) RemoteAddr() net.Addr { return c.addr }

type fixedRemoteAddr string

func (a fixedRemoteAddr) Network() string { return "tcp" }
func (a fixedRemoteAddr) String() string  { return string(a) }
