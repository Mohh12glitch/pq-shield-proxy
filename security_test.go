package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func testMonitorConfig() *Config {
	cfg := &Config{}
	cfg.applyDefaults()
	return cfg
}

func TestEventStoreCreatesUniqueEventsAndCopiesMetadata(t *testing.T) {
	store := NewEventStore(10, time.Hour)
	metadata := map[string]string{"source": "test"}
	event := store.Record(SecurityEvent{Category: EventUnexpectedMethod, Severity: SeverityInformational, Metadata: metadata})
	metadata["source"] = "changed"
	if event.ID == "" || event.Timestamp.IsZero() {
		t.Fatalf("event missing generated identity or timestamp: %+v", event)
	}
	items, total := store.List(10, 0)
	if total != 1 || items[0].Metadata["source"] != "test" {
		t.Fatalf("event store failed to copy event metadata: %+v", items)
	}
	if event.ID != items[0].ID {
		t.Fatalf("event identity changed: %q versus %q", event.ID, items[0].ID)
	}
}

func TestEventStoreRetentionBoundAndPagination(t *testing.T) {
	store := NewEventStore(3, time.Hour)
	store.Record(SecurityEvent{Timestamp: time.Now().Add(-2 * time.Hour), Category: EventTLSHandshakeFailure, Severity: SeverityLow})
	for i := 0; i < 5; i++ {
		store.Record(SecurityEvent{Category: EventClassicalConnection, Severity: SeverityMedium})
	}
	items, total := store.List(2, 0)
	if total != 3 || len(items) != 2 {
		t.Fatalf("retention or pagination failed: total=%d items=%d", total, len(items))
	}
	if items[0].Timestamp.Before(items[1].Timestamp) {
		t.Fatalf("events are not newest first: %+v", items)
	}
	if summary := store.Summary(); summary.Total != 3 || summary.BySeverity[SeverityMedium] != 3 {
		t.Fatalf("event summary counts are wrong: %+v", summary)
	}
}

func TestEventStoreConcurrentRecordingIsBoundedAndUnique(t *testing.T) {
	const records = 250
	store := NewEventStore(100, time.Hour)
	var wg sync.WaitGroup
	for i := 0; i < records; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			store.Record(SecurityEvent{Category: EventUnexpectedMethod, Severity: SeverityInformational})
		}()
	}
	wg.Wait()
	items, total := store.List(100, 0)
	if total != 100 || len(items) != 100 {
		t.Fatalf("event cap not enforced: total=%d len=%d", total, len(items))
	}
	ids := make(map[string]struct{}, len(items))
	for _, event := range items {
		if _, ok := ids[event.ID]; ok {
			t.Fatalf("duplicate event id %q", event.ID)
		}
		ids[event.ID] = struct{}{}
	}
}

func TestEventStoreEvictsOldestLowestSeverityFirst(t *testing.T) {
	store := NewEventStore(4, time.Hour)
	base := time.Now().UTC().Add(-time.Minute)
	record := func(severity EventSeverity, offset time.Duration) SecurityEvent {
		return store.Record(SecurityEvent{Timestamp: base.Add(offset), Category: EventUnexpectedMethod, Severity: severity})
	}

	high := record(SeverityHigh, time.Second)
	critical := record(SeverityCritical, 2*time.Second)
	oldLow := record(SeverityLow, 3*time.Second)
	newLow := record(SeverityLow, 4*time.Second)
	record(SeverityMedium, 5*time.Second) // must evict oldLow, not high or critical

	items, total := store.List(10, 0)
	if total != 4 {
		t.Fatalf("event store is not bounded: total=%d", total)
	}
	ids := make(map[string]bool, len(items))
	for _, event := range items {
		ids[event.ID] = true
	}
	if !ids[high.ID] || !ids[critical.ID] || !ids[newLow.ID] {
		t.Fatalf("low-severity eviction removed important events: %+v", items)
	}
	if ids[oldLow.ID] {
		t.Fatal("the oldest low-severity event should have been evicted first")
	}

	record(SeverityMedium, 6*time.Second) // evicts newLow, still not high or critical
	items, total = store.List(10, 0)
	if total != 4 {
		t.Fatalf("event store is not bounded after a second eviction: total=%d", total)
	}
	ids = make(map[string]bool, len(items))
	for _, event := range items {
		ids[event.ID] = true
	}
	if !ids[high.ID] || !ids[critical.ID] {
		t.Fatalf("medium events erased high or critical evidence: %+v", items)
	}
	if ids[newLow.ID] {
		t.Fatal("the remaining low-severity event should have been evicted next")
	}
}

func TestClassicalEventDeduplicationPerSourceWindow(t *testing.T) {
	cfg := testMonitorConfig()
	cfg.SecurityWindow = "1m"
	monitor := NewSecurityMonitor(cfg)
	classical := tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CurveID: tls.X25519}

	for i := 0; i < 3; i++ {
		monitor.RecordTLSConnection("192.0.2.10:4000", classical)
	}
	monitor.RecordTLSConnection("192.0.2.11:4000", classical)

	if inventory := monitor.Inventory(); inventory.ClassicalConnections != 4 {
		t.Fatalf("counters must count every connection: %+v", inventory)
	}
	if got := monitor.Events.Summary().ByCategory[EventClassicalConnection]; got != 2 {
		t.Fatalf("expected one classical event per source per window, got %d", got)
	}

	// Expire one source's deduplication window; the next connection records a
	// fresh event without changing how connections are counted.
	monitor.mu.Lock()
	monitor.classicalEvents["192.0.2.10"] = time.Now().Add(-time.Second)
	monitor.mu.Unlock()
	monitor.RecordTLSConnection("192.0.2.10:4000", classical)

	if inventory := monitor.Inventory(); inventory.ClassicalConnections != 5 {
		t.Fatalf("counters must count every connection after the window: %+v", inventory)
	}
	if got := monitor.Events.Summary().ByCategory[EventClassicalConnection]; got != 3 {
		t.Fatalf("expected a new classical event after the window, got %d", got)
	}
}

func TestClassicalEventDeduplicationStateIsBounded(t *testing.T) {
	monitor := NewSecurityMonitor(testMonitorConfig())
	monitor.maxSources = 2
	classical := tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CurveID: tls.X25519}
	for i := 1; i <= 5; i++ {
		monitor.RecordTLSConnection(fmt.Sprintf("192.0.2.%d:4000", i), classical)
	}
	monitor.mu.Lock()
	stateSize := len(monitor.classicalEvents)
	monitor.mu.Unlock()
	if stateSize > 2 {
		t.Fatalf("deduplication state exceeded its cap: %d", stateSize)
	}
}

func TestEventStoreSummaryMatchesStoredEvents(t *testing.T) {
	store := NewEventStore(4, time.Hour)
	base := time.Now().UTC().Add(-time.Minute)
	store.Record(SecurityEvent{Timestamp: base.Add(-2 * time.Hour), Category: EventTLSHandshakeFailure, Severity: SeverityLow})
	store.Record(SecurityEvent{Timestamp: base, Category: EventUnexpectedMethod, Severity: SeverityHigh})
	store.Record(SecurityEvent{Timestamp: base.Add(time.Second), Category: EventClassicalConnection, Severity: SeverityLow})
	store.Record(SecurityEvent{Timestamp: base.Add(2 * time.Second), Category: EventClassicalConnection, Severity: SeverityInformational})
	store.Record(SecurityEvent{Timestamp: base.Add(3 * time.Second), Category: EventAlert, Severity: SeverityCritical})
	store.Record(SecurityEvent{Timestamp: base.Add(4 * time.Second), Category: EventAlert, Severity: SeverityMedium})

	items, total := store.List(100, 0)
	want := EventSummary{Total: total, BySeverity: map[EventSeverity]int{}, ByCategory: map[EventCategory]int{}}
	for _, item := range items {
		want.BySeverity[item.Severity]++
		want.ByCategory[item.Category]++
	}
	got := store.Summary()
	if got.Total != want.Total || len(got.BySeverity) != len(want.BySeverity) || len(got.ByCategory) != len(want.ByCategory) {
		t.Fatalf("summary totals diverged: got %+v want %+v", got, want)
	}
	for severity, count := range want.BySeverity {
		if got.BySeverity[severity] != count {
			t.Fatalf("summary severity %q is %d, want %d", severity, got.BySeverity[severity], count)
		}
	}
	for category, count := range want.ByCategory {
		if got.ByCategory[category] != count {
			t.Fatalf("summary category %q is %d, want %d", category, got.ByCategory[category], count)
		}
	}
}

func TestAlertEnginePrunesWindowsAtMostOncePerWindow(t *testing.T) {
	engine := NewAlertEngine(time.Minute, time.Minute)
	now := time.Now()
	engine.Observe("stale", 1, now.Add(-10*time.Minute))
	engine.Observe("fresh", 1, now)
	if _, exists := engine.windows["stale"]; exists {
		t.Fatal("stale alert window was not pruned")
	}

	// A window that becomes stale within the current pruning interval must
	// survive until the next interval; pruning on every call is the cost this
	// test guards against.
	engine.windows["stale2"] = alertWindow{started: now.Add(-10 * time.Minute), count: 1, last: now.Add(-10 * time.Minute)}
	engine.Observe("fresh2", 1, now.Add(time.Second))
	if _, exists := engine.windows["stale2"]; !exists {
		t.Fatal("alert windows were pruned more than once per window")
	}
}

func TestAlertThresholdAndCooldown(t *testing.T) {
	engine := NewAlertEngine(time.Minute, 5*time.Minute)
	now := time.Now()
	if engine.Observe("tls", 2, now) {
		t.Fatal("alert fired below threshold")
	}
	if !engine.Observe("tls", 2, now.Add(time.Second)) {
		t.Fatal("alert did not fire at threshold")
	}
	if engine.Observe("tls", 2, now.Add(2*time.Second)) {
		t.Fatal("alert flooded during cooldown")
	}
	if engine.Observe("tls", 2, now.Add(2*time.Minute)) {
		t.Fatal("alert cooldown was not retained across threshold windows")
	}
	if engine.Observe("tls", 2, now.Add(6*time.Minute)) {
		t.Fatal("alert fired before a new threshold after cooldown")
	}
	if !engine.Observe("tls", 2, now.Add(6*time.Minute+time.Second)) {
		t.Fatal("alert did not rearm after cooldown and threshold")
	}
}

func TestMonitorClassifiesEventsAndTracksCrypto(t *testing.T) {
	cfg := testMonitorConfig()
	cfg.SecurityEventMax = 100
	cfg.ClassicalAlertThreshold = 1
	cfg.RequestRateThreshold = 2
	monitor := NewSecurityMonitor(cfg)
	monitor.RecordTLSConnection("192.0.2.1:4000", tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768})
	monitor.RecordTLSConnection("192.0.2.2:4000", tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CurveID: tls.X25519})
	monitor.RecordRequest("192.0.2.3:5000", http.MethodGet)
	monitor.RecordRequest("192.0.2.4:5000", "BREW")
	monitor.RecordSuspiciousRequest("192.0.2.5:5000", "/../../etc/passwd")
	monitor.RecordRequest("192.0.2.6:5000", http.MethodGet)
	monitor.RecordRequest("192.0.2.6:5000", http.MethodGet)
	inventory := monitor.Inventory()
	if inventory.ObservedConnections != 2 || inventory.HybridConnections != 1 || inventory.ClassicalConnections != 1 || inventory.PQAdoptionPercent == nil || *inventory.PQAdoptionPercent != 50 {
		t.Fatalf("cryptographic inventory inaccurate: %+v", inventory)
	}
	if inventory.KeyExchangeGroups["X25519MLKEM768"] != 1 || inventory.TLSVersions["TLS 1.3"] != 2 || len(inventory.PQAdoptionTrend) != 1 {
		t.Fatalf("cryptographic detail missing: %+v", inventory)
	}
	counts := monitor.Events.Summary().ByCategory
	for _, category := range []EventCategory{EventClassicalConnection, EventAlert, EventUnexpectedMethod, EventSuspiciousRequest, EventAbnormalRate} {
		if counts[category] == 0 {
			t.Errorf("expected %q event, got counts %+v", category, counts)
		}
	}
	if counts[EventUnexpectedMethod] != 1 || counts[EventSuspiciousRequest] != 1 {
		t.Fatalf("ordinary traffic was misclassified: %+v", counts)
	}
	events, _ := monitor.Events.List(100, 0)
	severityFound := map[EventSeverity]bool{}
	for _, event := range events {
		severityFound[event.Severity] = true
	}
	if !severityFound[SeverityLow] || !severityFound[SeverityMedium] {
		t.Fatalf("expected evidence-based low and medium severities, got %+v", severityFound)
	}
}

func TestRequestRateSourceStatePruningAndEviction(t *testing.T) {
	t.Run("prunes stale sources before adding", func(t *testing.T) {
		monitor := NewSecurityMonitor(testMonitorConfig())
		monitor.window = 10 * time.Second
		monitor.maxSources = 2
		now := time.Now()
		monitor.sources["192.0.2.1"] = sourceRate{started: now.Add(-30 * time.Second), lastSeen: now.Add(-30 * time.Second), count: 1}
		monitor.sources["192.0.2.2"] = sourceRate{started: now, lastSeen: now, count: 1}

		monitor.RecordRequest("192.0.2.3:5000", http.MethodGet)

		if _, exists := monitor.sources["192.0.2.1"]; exists {
			t.Fatal("stale source was retained")
		}
		if len(monitor.sources) != 2 {
			t.Fatalf("source state exceeded its configured cap: got %d, want 2", len(monitor.sources))
		}
		if _, exists := monitor.sources["192.0.2.3"]; !exists {
			t.Fatal("new source was not recorded after stale state pruning")
		}
	})

	t.Run("evicts the oldest source when all entries are active", func(t *testing.T) {
		monitor := NewSecurityMonitor(testMonitorConfig())
		monitor.window = 10 * time.Second
		monitor.maxSources = 2
		now := time.Now()
		monitor.sources["192.0.2.1"] = sourceRate{started: now.Add(-4 * time.Second), lastSeen: now.Add(-4 * time.Second), count: 1}
		monitor.sources["192.0.2.2"] = sourceRate{started: now.Add(-time.Second), lastSeen: now.Add(-time.Second), count: 1}

		monitor.RecordRequest("192.0.2.3:5000", http.MethodGet)

		if _, exists := monitor.sources["192.0.2.1"]; exists {
			t.Fatal("oldest source was not evicted")
		}
		if _, exists := monitor.sources["192.0.2.2"]; !exists {
			t.Fatal("newer source was evicted")
		}
		if _, exists := monitor.sources["192.0.2.3"]; !exists {
			t.Fatal("new source was not recorded after eviction")
		}
		if len(monitor.sources) != 2 {
			t.Fatalf("source state exceeded its configured cap: got %d, want 2", len(monitor.sources))
		}
	})
}

func TestBackendAndTLSFailureAlerts(t *testing.T) {
	cfg := testMonitorConfig()
	cfg.BackendFailureAlertThreshold = 2
	cfg.TLSFailureAlertThreshold = 2
	monitor := NewSecurityMonitor(cfg)
	monitor.RecordTLSFailure("192.0.2.4:4000", "handshake_failure", nil)
	monitor.RecordTLSFailure("192.0.2.4:4001", "handshake_failure", nil)
	monitor.RecordBackendFailure("192.0.2.7:5000", false)
	monitor.RecordBackendFailure("192.0.2.7:5000", true)
	summary := monitor.Summary()
	if summary.TLSHandshakeFailures != 2 || summary.BackendFailures != 2 || summary.BackendTimeouts != 1 || summary.AlertsEmitted < 2 {
		t.Fatalf("failure/alert counts inaccurate: %+v", summary)
	}
	if summary.Events.ByCategory[EventRepeatedFailures] == 0 || summary.Events.ByCategory[EventAlert] < 2 {
		t.Fatalf("failure alerts missing: %+v", summary.Events)
	}
	if summary.Events.BySeverity[SeverityHigh] == 0 {
		t.Fatalf("repeated TLS/backend alert severity was not classified high: %+v", summary.Events.BySeverity)
	}
}

func TestRepeatedFailedApplicationResponsesAndServerErrors(t *testing.T) {
	cfg := testMonitorConfig()
	cfg.FailedRequestThreshold = 2
	monitor := NewSecurityMonitor(cfg)
	monitor.RecordApplicationStatus("192.0.2.20:4500", http.StatusNotFound)
	if got := monitor.Events.Summary().ByCategory[EventRepeatedFailures]; got != 0 {
		t.Fatalf("single not-found response was treated as repeated failure: %d", got)
	}
	monitor.RecordApplicationStatus("192.0.2.20:4501", http.StatusForbidden)
	monitor.RecordApplicationStatus("192.0.2.21:4500", http.StatusInternalServerError)
	summary := monitor.Summary()
	if summary.Events.ByCategory[EventRepeatedFailures] != 1 || summary.Events.ByCategory[EventBackendResponseFailure] != 1 {
		t.Fatalf("failed response monitoring inaccurate: %+v", summary.Events)
	}
	if summary.BackendResponseFailures != 1 {
		t.Fatalf("backend server error counter inaccurate: %+v", summary)
	}
}

func TestProxyRecordsRepeatedApplicationFailures(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer backend.Close()
	cfg := &Config{Backend: backend.URL, Policy: "allow_classical", AllowInsecureBackend: true, FailedRequestThreshold: 2}
	cfg.applyDefaults()
	monitor := NewSecurityMonitor(cfg)
	handler, err := newHandler(cfg, newStats(), monitor)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/missing", nil)
		req.RemoteAddr = "192.0.2.40:5000"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != http.StatusNotFound {
			t.Fatalf("backend status changed by monitoring: %d", response.Code)
		}
	}
	if got := monitor.Events.Summary().ByCategory[EventRepeatedFailures]; got != 1 {
		t.Fatalf("repeated backend authorization/not-found result not recorded: %d", got)
	}
	events, _ := monitor.Events.List(10, 0)
	serialized, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serialized), "/missing") {
		t.Fatalf("event record persisted a request path: %s", serialized)
	}
}

func TestSuspiciousTraversalObservedBeforeServeMuxRedirect(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	cfg := &Config{Backend: backend.URL, Policy: "allow_classical", AllowInsecureBackend: true}
	cfg.applyDefaults()
	monitor := NewSecurityMonitor(cfg)
	handler, err := newHandler(cfg, newStats(), monitor)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/../../etc/passwd", nil)
	req.RemoteAddr = "192.0.2.41:5000"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if got := monitor.Events.Summary().ByCategory[EventSuspiciousRequest]; got != 1 {
		t.Fatalf("raw traversal path was not observed before routing: %d", got)
	}
}

func TestSecurityAPIAuthorizationPaginationAndValidation(t *testing.T) {
	monitor := NewSecurityMonitor(testMonitorConfig())
	monitor.Events.Record(SecurityEvent{Category: EventClassicalConnection, Severity: SeverityLow, SourceIP: "192.0.2.8", Description: "A classical connection was observed."})
	handler := securityAPIHandler(monitor, operationalPrefixes([]string{"127.0.0.1/32"}))

	denied := httptest.NewRecorder()
	deniedReq := httptest.NewRequest(http.MethodGet, "/__pqshield/security/events", nil)
	deniedReq.RemoteAddr = "192.0.2.10:9000"
	handler.ServeHTTP(denied, deniedReq)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("non-allowlisted source got %d", denied.Code)
	}
	for _, query := range []string{"?limit=0", "?limit=201", "?offset=-1", "?offset=1&offset=2", "?token=secret", "?limit=%zz"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, operationalRequest(http.MethodGet, "/__pqshield/security/events"+query))
		if response.Code != http.StatusBadRequest {
			t.Errorf("invalid query %q returned %d", query, response.Code)
		}
	}

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, operationalRequest(http.MethodGet, "/__pqshield/security/events?limit=1&offset=0"))
	if response.Code != http.StatusOK {
		t.Fatalf("valid page returned %d", response.Code)
	}
	var page eventPage
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].SourceIP != "192.0.2.8" {
		t.Fatalf("event page inaccurate: %+v", page)
	}
	post := httptest.NewRecorder()
	handler.ServeHTTP(post, operationalRequest(http.MethodPost, "/__pqshield/security/events"))
	if post.Code != http.StatusMethodNotAllowed || post.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("mutation method was not rejected correctly: status=%d allow=%q", post.Code, post.Header().Get("Allow"))
	}
}

func TestOperationalCIDRProtectsAllMonitoringRoutes(t *testing.T) {
	cfg := &Config{Backend: "https://backend.example", Policy: "allow_classical", OperationalAllowedCIDRs: []string{"192.0.2.0/24"}}
	cfg.applyDefaults()
	handler, err := newHandler(cfg, newStats())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/__pqshield/", "/__pqshield/stats", "/__pqshield/healthz", "/__pqshield/readyz", "/__pqshield/security/summary"} {
		req := operationalRequest(http.MethodGet, path)
		req.RemoteAddr = "127.0.0.1:12345"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != http.StatusForbidden {
			t.Errorf("non-allowlisted source accessed %s: status %d", path, response.Code)
		}
	}
}

func TestOperationalEndpointsNotReachableThroughPathVariants(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	cfg := &Config{
		Backend:                 backend.URL,
		Policy:                  "allow_classical",
		AllowInsecureBackend:    true,
		OperationalAllowedCIDRs: []string{"192.0.2.0/24"},
	}
	cfg.applyDefaults()
	handler, err := newHandler(cfg, newStats())
	if err != nil {
		t.Fatal(err)
	}
	variants := []string{
		"/__pqshield/./stats",
		"/__pqshield/../__pqshield/stats",
		"/__pqshield/%2e/stats",
		"/__pqshield/%2e%2e/__pqshield/stats",
		"/__pqshield/%2E%2E/__pqshield/stats",
		"//__pqshield/stats",
		"/%5f%5fpqshield/stats",
		"/__pqshield%2fstats",
		"/__pqshield/security/../stats",
		"/__pqshield/security/%2e%2e/stats",
		"/foo/../__pqshield/stats",
		"/./__pqshield/stats",
		"/__pqshield/..;/stats",
		"/__pqshield/%2e%2e;/stats",
	}
	for _, target := range variants {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		if recorder.Code == http.StatusOK {
			t.Errorf("%s reached an operational handler from a disallowed source", target)
		}
		if body := recorder.Body.String(); strings.Contains(body, "total_requests") || strings.Contains(body, "observed_connections") || strings.Contains(body, "by_key_exchange_group") {
			t.Errorf("%s returned operational data from a disallowed source", target)
		}
	}
}

func TestSecurityDashboardHooksAndProtectedEndpoints(t *testing.T) {
	shield, _ := startShield(t, "allow_classical")
	client := testClient(tls.X25519MLKEM768)
	defer client.CloseIdleConnections()
	resp, err := client.Get(shield.URL + "/__pqshield/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dashboard inaccessible from loopback: %d", resp.StatusCode)
	}
	var body []byte
	body, _ = io.ReadAll(resp.Body)
	for _, marker := range []string{"Security events", "Cryptographic inventory", "Observed PQ adoption trend", "/__pqshield/security/summary"} {
		if !strings.Contains(string(body), marker) {
			t.Errorf("dashboard missing monitoring integration marker %q", marker)
		}
	}
	for _, endpoint := range []string{"summary", "event-stats", "events", "inventory"} {
		apiResp, apiErr := client.Get(shield.URL + "/__pqshield/security/" + endpoint)
		if apiErr != nil {
			t.Fatal(apiErr)
		}
		apiResp.Body.Close()
		if apiResp.StatusCode != http.StatusOK {
			t.Errorf("security endpoint %s returned %d", endpoint, apiResp.StatusCode)
		}
	}
	inventoryResp, err := client.Get(shield.URL + "/__pqshield/security/inventory")
	if err != nil {
		t.Fatal(err)
	}
	var inventory CryptoInventory
	if err := json.NewDecoder(inventoryResp.Body).Decode(&inventory); err != nil {
		t.Fatal(err)
	}
	inventoryResp.Body.Close()
	if inventory.ObservedConnections == 0 {
		t.Fatal("TLS connection inventory did not observe the dashboard client connection")
	}
	if inventory.CertificateSignature == "" || !strings.Contains(inventory.CertificateSignatureNote, "CertificateVerify") {
		t.Fatalf("certificate signature is missing or not distinguished from handshake authentication: %+v", inventory)
	}
}

func TestTLSHandshakeFailureRecordedWithoutChangingPQPolicy(t *testing.T) {
	shield, _ := startShield(t, "require_pq")
	classical := testClient(tls.X25519)
	if _, err := classical.Get(shield.URL); err == nil {
		t.Fatal("classical-only handshake unexpectedly succeeded under require_pq")
	}
	classical.CloseIdleConnections()
	hybrid := testClient(tls.X25519MLKEM768)
	defer hybrid.CloseIdleConnections()
	resp, err := hybrid.Get(shield.URL + "/__pqshield/security/summary")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var summary ThreatSummary
	if err := json.NewDecoder(resp.Body).Decode(&summary); err != nil {
		t.Fatal(err)
	}
	if summary.TLSHandshakeFailures != 1 || summary.Events.ByCategory[EventTLSHandshakeFailure] != 1 {
		t.Fatalf("failed TLS handshake was not recorded exactly once: %+v", summary)
	}
}
