package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func startPerformanceBackend(tb testing.TB, scheme string, handler http.Handler) (string, string, func()) {
	tb.Helper()
	if scheme == "http" {
		backend := httptest.NewServer(handler)
		return backend.URL, "", backend.Close
	}

	backend := httptest.NewTLSServer(handler)
	caPath := filepath.Join(tb.TempDir(), "backend-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: backend.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0600); err != nil {
		backend.Close()
		tb.Fatal(err)
	}
	return backend.URL, caPath, backend.Close
}

func newPerformanceHandler(tb testing.TB, backendURL, caPath, timeout string) http.Handler {
	return newPerformanceHandlerWithPool(tb, backendURL, caPath, timeout, 0, 0)
}

func newPerformanceHandlerWithPool(tb testing.TB, backendURL, caPath, timeout string, maxConns, maxIdle int) http.Handler {
	tb.Helper()
	cfg := &Config{
		Backend:                      backendURL,
		BackendCAFile:                caPath,
		Policy:                       "allow_classical",
		AllowInsecureBackend:         true,
		BackendResponseHeaderTimeout: timeout,
		BackendMaxConnsPerHost:       maxConns,
		BackendMaxIdleConnsPerHost:   maxIdle,
	}
	cfg.applyDefaults()
	handler, err := newHandler(cfg, newStats(), NewSecurityMonitor(cfg))
	if err != nil {
		tb.Fatal(err)
	}
	return handler
}

func silencePerformanceLogs(tb testing.TB) {
	tb.Helper()
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	tb.Cleanup(func() { slog.SetDefault(previousLogger) })
}

func TestProxySustainedTrafficAndSpike(t *testing.T) {
	silencePerformanceLogs(t)
	var backendRequests atomic.Int64
	backendURL, caPath, closeBackend := startPerformanceBackend(t, "http", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		backendRequests.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer closeBackend()

	stats := newStats()
	cfg := &Config{Backend: backendURL, Policy: "allow_classical", AllowInsecureBackend: true, BackendCAFile: caPath}
	cfg.applyDefaults()
	handler, err := newHandler(cfg, stats, NewSecurityMonitor(cfg))
	if err != nil {
		t.Fatal(err)
	}

	runConcurrentProxyStage(t, handler, "sustained", 32, 100)
	runConcurrentProxyStage(t, handler, "spike", 128, 12)

	want := int64(32*100 + 128*12)
	if got := backendRequests.Load(); got != want {
		t.Fatalf("backend received %d requests, want %d", got, want)
	}
	if got := stats.snapshot().Total; got != int(want) {
		t.Fatalf("proxy counted %d requests, want %d", got, want)
	}
}

func runConcurrentProxyStage(t *testing.T, handler http.Handler, name string, workers, requestsPerWorker int) {
	t.Helper()
	latencies := make(chan time.Duration, workers*requestsPerWorker)
	errs := make(chan error, workers*requestsPerWorker)
	var wg sync.WaitGroup
	started := time.Now()
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for requestNumber := 0; requestNumber < requestsPerWorker; requestNumber++ {
				request := httptest.NewRequest(http.MethodGet, "/", nil)
				request.RemoteAddr = "192.0.2." + strconv.Itoa(worker%250+1) + ":12345"
				response := httptest.NewRecorder()
				before := time.Now()
				handler.ServeHTTP(response, request)
				latencies <- time.Since(before)
				if response.Code != http.StatusOK || response.Body.String() != "ok" {
					errs <- fmt.Errorf("worker %d request %d: status=%d body=%q", worker, requestNumber, response.Code, response.Body.String())
				}
			}
		}(worker)
	}
	wg.Wait()
	close(latencies)
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	samples := make([]time.Duration, 0, workers*requestsPerWorker)
	for latency := range latencies {
		samples = append(samples, latency)
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	elapsed := time.Since(started)
	if len(samples) == 0 {
		t.Fatalf("%s stage produced no samples", name)
	}
	t.Logf("%s: requests=%d workers=%d elapsed=%s throughput=%.0f req/s p50=%s p95=%s p99=%s",
		name, len(samples), workers, elapsed, float64(len(samples))/elapsed.Seconds(),
		percentile(samples, 50), percentile(samples, 95), percentile(samples, 99))
}

func percentile(samples []time.Duration, value int) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	index := (len(samples)*value+99)/100 - 1
	if index < 0 {
		index = 0
	}
	if index >= len(samples) {
		index = len(samples) - 1
	}
	return samples[index]
}

func TestProxyRecoversAfterBackendConnectionFailure(t *testing.T) {
	silencePerformanceLogs(t)
	var failFirst atomic.Bool
	failFirst.Store(true)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failFirst.CompareAndSwap(true, false) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		_, _ = io.WriteString(w, "recovered")
	}))
	defer backend.Close()
	handler := newPerformanceHandler(t, backend.URL, "", "1s")

	first := httptest.NewRecorder()
	handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/", nil))
	if first.Code != http.StatusBadGateway {
		t.Fatalf("first request after backend reset returned %d, want 502", first.Code)
	}
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/", nil))
	if second.Code != http.StatusOK || second.Body.String() != "recovered" {
		t.Fatalf("proxy did not recover after backend connection failure: status=%d body=%q", second.Code, second.Body.String())
	}
}

func TestProxyRequestCancellationReachesBackend(t *testing.T) {
	silencePerformanceLogs(t)
	started := make(chan struct{})
	cancelled := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(cancelled)
	}))
	defer backend.Close()
	handler := newPerformanceHandler(t, backend.URL, "", "2s")

	ctx, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	responseDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(httptest.NewRecorder(), request)
		close(responseDone)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("backend did not receive request")
	}
	cancel()
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("request cancellation did not reach backend")
	}
	select {
	case <-responseDone:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy handler did not return after cancellation")
	}
}

func TestIndependentBackendConfigurationsUnderConcurrency(t *testing.T) {
	silencePerformanceLogs(t)
	const requests = 80
	results := []struct {
		body string
		want string
	}{
		{body: "application-a", want: "application-a"},
		{body: "application-b", want: "application-b"},
	}
	var wg sync.WaitGroup
	errCh := make(chan error, len(results)*requests)
	for _, result := range results {
		result := result
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, result.body)
		}))
		handler := newPerformanceHandler(t, backend.URL, "", "2s")
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer backend.Close()
			for i := 0; i < requests; i++ {
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
				if response.Code != http.StatusOK || response.Body.String() != result.want {
					errCh <- fmt.Errorf("expected %q, got status=%d body=%q", result.want, response.Code, response.Body.String())
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestGracefulShutdownWaitsForActiveRequest(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseActive := func() { releaseOnce.Do(func() { close(release) }) }
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		_, _ = io.WriteString(w, "completed")
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		releaseActive()
		_ = server.Close()
		_ = listener.Close()
	})
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- serveUntilShutdown(ctx, server, func() error { return server.Serve(listener) })
	}()
	responseDone := make(chan *http.Response, 1)
	requestErr := make(chan error, 1)
	go func() {
		response, err := http.Get("http://" + listener.Addr().String())
		if err != nil {
			requestErr <- err
			return
		}
		responseDone <- response
	}()
	select {
	case <-entered:
	case err := <-requestErr:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("request did not reach server")
	}
	cancel()
	select {
	case err := <-serveDone:
		t.Fatalf("shutdown returned before active request completed: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	releaseActive()
	select {
	case response := <-responseDone:
		body, readErr := io.ReadAll(response.Body)
		response.Body.Close()
		if readErr != nil || response.StatusCode != http.StatusOK || string(body) != "completed" {
			t.Fatalf("active response was lost during shutdown: status=%d body=%q err=%v", response.StatusCode, body, readErr)
		}
	case err := <-requestErr:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("active request did not finish")
	}
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("graceful shutdown returned an error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not stop after active request completed")
	}
}

func BenchmarkProxyThroughput(b *testing.B) {
	for _, backendScheme := range []string{"http", "https"} {
		for _, maxIdle := range []int{2, 32} {
			benchName := fmt.Sprintf("%s_backend/idle_%d", strings.ToUpper(backendScheme), maxIdle)
			b.Run(benchName, func(b *testing.B) {
				backendURL, caPath, closeBackend := startPerformanceBackend(b, backendScheme, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_, _ = io.WriteString(w, "ok")
				}))
				defer closeBackend()
				previousLogger := slog.Default()
				slog.SetDefault(slog.New(slog.NewJSONHandler(io.Discard, nil)))
				defer slog.SetDefault(previousLogger)
				handler := newPerformanceHandlerWithPool(b, backendURL, caPath, "30s", 256, maxIdle)
				var failed atomic.Int64
				b.ReportAllocs()
				b.ResetTimer()
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						response := httptest.NewRecorder()
						handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
						if response.Code != http.StatusOK {
							failed.Add(1)
						}
					}
				})
				elapsed := b.Elapsed()
				b.StopTimer()
				b.ReportMetric(float64(b.N)/elapsed.Seconds(), "req/s")
				if got := failed.Load(); got != 0 {
					b.Fatalf("%d requests returned non-200 responses", got)
				}
			})
		}
	}
}

func TestBackendTransportConnectionLimit(t *testing.T) {
	silencePerformanceLogs(t)
	var current, maximum atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		active := current.Add(1)
		for old := maximum.Load(); active > old && !maximum.CompareAndSwap(old, active); old = maximum.Load() {
		}
		time.Sleep(10 * time.Millisecond)
		current.Add(-1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	cfg := &Config{
		Backend: backend.URL, Policy: "allow_classical", AllowInsecureBackend: true,
		BackendMaxConnsPerHost: 3, BackendMaxIdleConnsPerHost: 3,
	}
	cfg.applyDefaults()
	handler, err := newHandler(cfg, newStats(), NewSecurityMonitor(cfg))
	if err != nil {
		t.Fatal(err)
	}

	const clients = 36
	var wg sync.WaitGroup
	errCh := make(chan int, clients)
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
			if response.Code != http.StatusNoContent {
				errCh <- response.Code
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for status := range errCh {
		t.Errorf("proxy returned status %d", status)
	}
	if got := maximum.Load(); got > int64(cfg.BackendMaxConnsPerHost) {
		t.Fatalf("backend observed %d concurrent requests, configured per-host cap is %d", got, cfg.BackendMaxConnsPerHost)
	}
	if got := maximum.Load(); got < 2 {
		t.Fatalf("backend concurrency did not exercise the configured pool: %d", got)
	}
}

func TestBackendTransportPoolDefaultsAndValidation(t *testing.T) {
	cfg := &Config{Backend: "https://backend.example", Policy: "allow_classical"}
	cfg.applyDefaults()
	if cfg.BackendMaxConnsPerHost != 256 || cfg.BackendMaxIdleConnsPerHost != 32 {
		t.Fatalf("unexpected upstream pool defaults: max=%d idle=%d", cfg.BackendMaxConnsPerHost, cfg.BackendMaxIdleConnsPerHost)
	}
	transport, err := newBackendTransport(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if transport.MaxConnsPerHost != 256 || transport.MaxIdleConnsPerHost != 32 || transport.MaxIdleConns != 32 {
		t.Fatalf("transport did not apply configured pool bounds: %+v", transport)
	}
	for _, tc := range []struct {
		name string
		max  int
		idle int
	}{
		{name: "zero active", max: 0, idle: 1},
		{name: "idle exceeds active", max: 4, idle: 5},
		{name: "idle zero", max: 4, idle: 0},
		{name: "active too high", max: 100001, idle: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := *cfg
			invalid.BackendMaxConnsPerHost = tc.max
			invalid.BackendMaxIdleConnsPerHost = tc.idle
			if err := invalid.validate(); err == nil {
				t.Fatal("invalid connection pool limits were accepted")
			}
		})
	}
}

func BenchmarkTLS13Handshake(b *testing.B) {
	for _, test := range []struct {
		name   string
		policy string
		group  tls.CurveID
	}{
		{name: "X25519MLKEM768", policy: "require_pq", group: tls.X25519MLKEM768},
		{name: "X25519", policy: "allow_classical", group: tls.X25519},
	} {
		b.Run(test.name, func(b *testing.B) {
			cfg := &Config{Policy: test.policy}
			serverTLS, err := newTLSConfig(cfg)
			if err != nil {
				b.Fatal(err)
			}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			server.TLS = serverTLS
			server.StartTLS()
			defer server.Close()

			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			tlsClient := &tls.Config{
				RootCAs: roots, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{test.group},
			}
			address := strings.TrimPrefix(server.URL, "https://")
			var failed atomic.Int64
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", address, tlsClient)
				if err != nil {
					b.Fatal(err)
				}
				if got := conn.ConnectionState().CurveID; got != test.group {
					failed.Add(1)
				}
				if err := conn.Close(); err != nil {
					b.Fatal(err)
				}
			}
			elapsed := b.Elapsed()
			b.StopTimer()
			b.ReportMetric(float64(b.N)/elapsed.Seconds(), "handshakes/s")
			if got := failed.Load(); got != 0 {
				b.Fatalf("%d handshakes negotiated an unexpected group", got)
			}
		})
	}
}

// seedEventStore fills a store without going through Record, so benchmark
// setup does not dominate the measured operation.
func seedEventStore(maxEvents int, severity EventSeverity) *EventStore {
	store := NewEventStore(maxEvents, 24*time.Hour)
	base := time.Now().Add(-time.Duration(maxEvents) * time.Millisecond)
	for i := 0; i < maxEvents; i++ {
		event := SecurityEvent{
			ID:        strconv.Itoa(i),
			Timestamp: base.Add(time.Duration(i) * time.Millisecond),
			Category:  EventClassicalConnection,
			Severity:  severity,
		}
		store.events = append(store.events, event)
		store.addCountsLocked(event)
	}
	return store
}

func BenchmarkEventStoreRecordAtCapacity(b *testing.B) {
	const maxEvents = 100000
	for _, severity := range []EventSeverity{SeverityLow, SeverityHigh} {
		b.Run(string(severity), func(b *testing.B) {
			store := seedEventStore(maxEvents, severity)
			event := SecurityEvent{Category: EventClassicalConnection, Severity: severity}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				store.Record(event)
			}
		})
	}
}

func BenchmarkEventStoreSummaryAtCapacity(b *testing.B) {
	store := seedEventStore(100000, SeverityLow)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = store.Summary()
	}
}

func BenchmarkAlertEngineObserveWithManyWindows(b *testing.B) {
	engine := NewAlertEngine(time.Minute, time.Minute)
	now := time.Now()
	for i := 0; i < 10000; i++ {
		engine.windows[strconv.Itoa(i)] = alertWindow{started: now, last: now, count: 1}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		engine.Observe("hot", 1, now)
	}
}
