package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type CryptoInventory struct {
	ObservedConnections        uint64            `json:"observed_connections"`
	HybridConnections          uint64            `json:"hybrid_connections"`
	ClassicalConnections       uint64            `json:"classical_connections"`
	HandshakeFailures          uint64            `json:"handshake_failures"`
	TLSVersions                map[string]uint64 `json:"tls_versions"`
	KeyExchangeGroups          map[string]uint64 `json:"key_exchange_groups"`
	PQAdoptionPercent          *float64          `json:"pq_adoption_percent"`
	PQAdoptionTrend            []AdoptionSample  `json:"pq_adoption_trend"`
	CertificateSignature       string            `json:"listener_certificate_signature_algorithm"`
	CertificateSignatureNote   string            `json:"certificate_signature_note"`
	KeyExchangeObservationNote string            `json:"key_exchange_observation_note"`
}

type AdoptionSample struct {
	Timestamp           time.Time `json:"timestamp"`
	ObservedConnections uint64    `json:"observed_connections"`
	PQAdoptionPercent   float64   `json:"pq_adoption_percent"`
}

type ThreatSummary struct {
	Events                  EventSummary `json:"events"`
	TLSHandshakeFailures    uint64       `json:"tls_handshake_failures"`
	BackendFailures         uint64       `json:"backend_failures"`
	BackendTimeouts         uint64       `json:"backend_timeouts"`
	BackendResponseFailures uint64       `json:"backend_response_failures"`
	AlertsEmitted           uint64       `json:"alerts_emitted"`
}

type alertWindow struct {
	started time.Time
	count   int
	last    time.Time
}

type AlertEngine struct {
	mu        sync.Mutex
	windows   map[string]alertWindow
	cooldown  time.Duration
	window    time.Duration
	lastPrune time.Time
}

func NewAlertEngine(window, cooldown time.Duration) *AlertEngine {
	if window <= 0 {
		window = time.Minute
	}
	if cooldown <= 0 {
		cooldown = 5 * time.Minute
	}
	return &AlertEngine{windows: make(map[string]alertWindow), window: window, cooldown: cooldown}
}

func (a *AlertEngine) Observe(key string, threshold int, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	// Stale-window cleanup is O(number of sources). Do it at most once per
	// window instead of on every observation.
	if a.lastPrune.IsZero() || now.Sub(a.lastPrune) >= a.window {
		for existing, item := range a.windows {
			if now.Sub(item.started) > 2*a.window && now.Sub(item.last) > a.cooldown {
				delete(a.windows, existing)
			}
		}
		a.lastPrune = now
	}
	if _, exists := a.windows[key]; !exists && len(a.windows) >= 10000 {
		oldestKey := ""
		var oldest time.Time
		for candidate, item := range a.windows {
			if oldestKey == "" || item.last.Before(oldest) {
				oldestKey, oldest = candidate, item.last
			}
		}
		delete(a.windows, oldestKey)
	}
	item := a.windows[key]
	if item.started.IsZero() || now.Sub(item.started) >= a.window {
		item = alertWindow{started: now, last: item.last}
	}
	item.count++
	if item.count < threshold || (!item.last.IsZero() && now.Sub(item.last) < a.cooldown) {
		a.windows[key] = item
		return false
	}
	item.last = now
	a.windows[key] = item
	return true
}

type sourceRate struct {
	started  time.Time
	lastSeen time.Time
	count    int
}

type SecurityMonitor struct {
	Events *EventStore
	alerts *AlertEngine

	classicalThreshold      int
	tlsFailureThreshold     int
	backendFailureThreshold int
	requestRateThreshold    int
	failedRequestThreshold  int
	window                  time.Duration
	maxSources              int

	mu                      sync.Mutex
	inventory               CryptoInventory
	adoptionTrend           []AdoptionSample
	tlsFailures             uint64
	backendFailures         uint64
	backendTimeouts         uint64
	backendResponseFailures uint64
	alertsEmitted           uint64
	backendUnavailable      bool
	sources                 map[string]sourceRate
	expectedRejects         map[string]time.Time
	classicalEvents         map[string]time.Time
}

func NewSecurityMonitor(cfg *Config) *SecurityMonitor {
	configCopy := *cfg
	configCopy.applyDefaults()
	cfg = &configCopy
	window := mustConfigDuration(cfg.SecurityWindow, time.Minute)
	cooldown := mustConfigDuration(cfg.AlertCooldown, 5*time.Minute)
	return &SecurityMonitor{
		Events:                  NewEventStore(cfg.SecurityEventMax, mustConfigDuration(cfg.SecurityEventRetention, 24*time.Hour)),
		alerts:                  NewAlertEngine(window, cooldown),
		classicalThreshold:      cfg.ClassicalAlertThreshold,
		tlsFailureThreshold:     cfg.TLSFailureAlertThreshold,
		backendFailureThreshold: cfg.BackendFailureAlertThreshold,
		requestRateThreshold:    cfg.RequestRateThreshold,
		failedRequestThreshold:  cfg.FailedRequestThreshold,
		window:                  window,
		maxSources:              10000,
		inventory: CryptoInventory{
			TLSVersions:                map[string]uint64{},
			KeyExchangeGroups:          map[string]uint64{},
			CertificateSignatureNote:   "Algorithm encoded in the configured listener certificate; this is not a per-connection CertificateVerify observation.",
			KeyExchangeObservationNote: "TLS version and key-exchange group are observed from completed client connections. PQ indicates hybrid X25519MLKEM768 key exchange, not post-quantum certificate authentication.",
		},
		sources:         make(map[string]sourceRate),
		expectedRejects: make(map[string]time.Time),
		classicalEvents: make(map[string]time.Time),
	}
}

func mustConfigDuration(value string, fallback time.Duration) time.Duration {
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

func sourceIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return ""
	}
	return host
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "unknown"
	}
}

func (m *SecurityMonitor) SetCertificateSignature(name string) {
	m.mu.Lock()
	m.inventory.CertificateSignature = name
	m.mu.Unlock()
}

// tlsConnectionRecorder counts a TLS connection once, after the handshake has
// completed and the server has read a request. tls.Config.VerifyConnection runs
// before a TLS 1.3 client has validated the certificate, so recording there
// would count clients that reject the certificate as successful PQ connections.
type tlsConnectionRecorder struct {
	monitor *SecurityMonitor
	mu      sync.Mutex
	seen    map[net.Conn]struct{}
}

func newTLSConnectionRecorder(monitor *SecurityMonitor) func(net.Conn, http.ConnState) {
	if monitor == nil {
		return nil
	}
	recorder := &tlsConnectionRecorder{monitor: monitor, seen: make(map[net.Conn]struct{})}
	return recorder.record
}

func (r *tlsConnectionRecorder) record(conn net.Conn, state http.ConnState) {
	switch state {
	case http.StateActive:
		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			return
		}
		handshake := tlsConn.ConnectionState()
		if !handshake.HandshakeComplete {
			return
		}
		r.mu.Lock()
		if _, recorded := r.seen[conn]; recorded {
			r.mu.Unlock()
			return
		}
		r.seen[conn] = struct{}{}
		r.mu.Unlock()
		r.monitor.RecordTLSConnection(conn.RemoteAddr().String(), handshake)
	case http.StateHijacked, http.StateClosed:
		r.mu.Lock()
		delete(r.seen, conn)
		r.mu.Unlock()
	}
}

func (m *SecurityMonitor) RecordTLSConnection(remoteAddr string, state tls.ConnectionState) {
	group := state.CurveID.String()
	if group == "" {
		group = "unknown"
	}
	version := tlsVersionName(state.Version)
	pq := strings.Contains(group, "MLKEM")
	m.mu.Lock()
	m.inventory.ObservedConnections++
	m.inventory.TLSVersions[version]++
	m.inventory.KeyExchangeGroups[group]++
	if pq {
		m.inventory.HybridConnections++
	} else {
		m.inventory.ClassicalConnections++
	}
	minute := time.Now().UTC().Truncate(time.Minute)
	percent := 0.0
	if m.inventory.ObservedConnections > 0 {
		percent = float64(m.inventory.HybridConnections) * 100 / float64(m.inventory.ObservedConnections)
	}
	sample := AdoptionSample{Timestamp: minute, ObservedConnections: m.inventory.ObservedConnections, PQAdoptionPercent: percent}
	if n := len(m.adoptionTrend); n > 0 && m.adoptionTrend[n-1].Timestamp.Equal(minute) {
		m.adoptionTrend[n-1] = sample
	} else {
		m.adoptionTrend = append(m.adoptionTrend, sample)
		if len(m.adoptionTrend) > 60 {
			m.adoptionTrend = append([]AdoptionSample(nil), m.adoptionTrend[len(m.adoptionTrend)-60:]...)
		}
	}
	m.mu.Unlock()
	if !pq {
		ip := sourceIP(remoteAddr)
		// One classical event per source per window. The inventory counters
		// above still count every connection; this limits only event noise so
		// an attacker cannot flush important events with repeated connections.
		key := ip
		if key == "" {
			key = remoteAddr
		}
		if m.shouldRecordClassicalEvent(key, time.Now().UTC()) {
			m.Events.Record(SecurityEvent{Category: EventClassicalConnection, Severity: SeverityLow, SourceIP: ip, Description: "A completed TLS connection used classical key exchange.", Metadata: map[string]string{"tls_version": version, "key_exchange_group": group}})
		}
		m.maybeAlert("classical:"+ip, m.classicalThreshold, ip, "Classical-only connection alert", map[string]string{"key_exchange_group": group})
	}
}

// shouldRecordClassicalEvent reports whether a classical connection from key
// should be stored as an event, and remembers it for one security window.
func (m *SecurityMonitor) shouldRecordClassicalEvent(key string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if until, seen := m.classicalEvents[key]; seen && now.Before(until) {
		return false
	}
	if len(m.classicalEvents) >= m.maxSources {
		for existing, until := range m.classicalEvents {
			if !now.Before(until) {
				delete(m.classicalEvents, existing)
			}
		}
	}
	if len(m.classicalEvents) >= m.maxSources {
		var oldestKey string
		var oldestExpiry time.Time
		for existing, until := range m.classicalEvents {
			if oldestKey == "" || until.Before(oldestExpiry) {
				oldestKey, oldestExpiry = existing, until
			}
		}
		delete(m.classicalEvents, oldestKey)
	}
	m.classicalEvents[key] = now.Add(m.window)
	return true
}

func (m *SecurityMonitor) MarkPolicyRejection(remoteAddr string, groups []tls.CurveID) {
	key := remoteAddr
	m.mu.Lock()
	for existing, until := range m.expectedRejects {
		if time.Now().After(until) {
			delete(m.expectedRejects, existing)
		}
	}
	if len(m.expectedRejects) >= m.maxSources {
		for existing := range m.expectedRejects {
			delete(m.expectedRejects, existing)
			break
		}
	}
	m.expectedRejects[key] = time.Now().Add(10 * time.Second)
	m.mu.Unlock()
	m.RecordTLSFailure(remoteAddr, "pq_policy_rejection", map[string]string{"offered_groups": curveNames(groups)})
}

func curveNames(groups []tls.CurveID) string {
	if len(groups) == 0 {
		return "none"
	}
	values := make([]string, 0, len(groups))
	for _, group := range groups {
		values = append(values, group.String())
	}
	return strings.Join(values, ",")
}

func (m *SecurityMonitor) ConsumeExpectedRejection(remoteAddr string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	until, ok := m.expectedRejects[remoteAddr]
	delete(m.expectedRejects, remoteAddr)
	return ok && time.Now().Before(until)
}

func (m *SecurityMonitor) RecordTLSFailure(remoteAddr, reason string, metadata map[string]string) {
	ip := sourceIP(remoteAddr)
	m.mu.Lock()
	m.tlsFailures++
	m.inventory.HandshakeFailures++
	m.mu.Unlock()
	if metadata == nil {
		metadata = map[string]string{}
	}
	metadata["failure_type"] = reason
	m.Events.Record(SecurityEvent{Category: EventTLSHandshakeFailure, Severity: SeverityInformational, SourceIP: ip, Description: "A TLS handshake did not complete.", Metadata: metadata})
	if ip != "" && m.alerts.Observe("tls-failure:"+ip, m.tlsFailureThreshold, time.Now()) {
		m.emitAlertSeverity("repeated_tls_failures:"+ip, ip, "Repeated TLS handshake failures observed.", map[string]string{"threshold": strconv.Itoa(m.tlsFailureThreshold)}, SeverityHigh)
	}
}

func (m *SecurityMonitor) RecordBackendFailure(remoteAddr string, timeout bool) {
	ip := sourceIP(remoteAddr)
	m.mu.Lock()
	m.backendFailures++
	if timeout {
		m.backendTimeouts++
	}
	m.backendUnavailable = true
	m.mu.Unlock()
	category, description, severity := EventBackendFailure, "A backend request could not be completed.", SeverityLow
	if timeout {
		category, description, severity = EventBackendTimeout, "A backend request exceeded its configured response timeout.", SeverityMedium
	}
	m.Events.Record(SecurityEvent{Category: category, Severity: severity, SourceIP: ip, Description: description})
	if m.alerts.Observe("backend:availability", m.backendFailureThreshold, time.Now()) {
		m.emitAlertSeverity("backend:availability", "", "Backend failures exceeded the configured threshold.", map[string]string{"threshold": strconv.Itoa(m.backendFailureThreshold)}, SeverityHigh)
	}
	if ip != "" && m.alerts.Observe("request-failure:"+ip, m.backendFailureThreshold, time.Now()) {
		m.Events.Record(SecurityEvent{Category: EventRepeatedFailures, Severity: SeverityMedium, SourceIP: ip, Description: "Repeated backend request failures were observed from this source."})
	}
}

func (m *SecurityMonitor) RecordBackendSuccess() {
	m.mu.Lock()
	wasUnavailable := m.backendUnavailable
	m.backendUnavailable = false
	m.mu.Unlock()
	if wasUnavailable && m.alerts.Observe("backend:recovered", 1, time.Now()) {
		m.emitAlertSeverity("backend:recovered", "", "Backend connectivity recovered.", nil, SeverityInformational)
	}
}

func (m *SecurityMonitor) RecordApplicationStatus(remoteAddr string, statusCode int) {
	if statusCode >= 500 {
		m.mu.Lock()
		m.backendResponseFailures++
		m.mu.Unlock()
		m.Events.Record(SecurityEvent{Category: EventBackendResponseFailure, Severity: SeverityLow, Description: "The backend returned a server error response.", Metadata: map[string]string{"status_code": strconv.Itoa(statusCode)}})
	}
	if statusCode != http.StatusUnauthorized && statusCode != http.StatusForbidden && statusCode != http.StatusNotFound {
		return
	}
	ip := sourceIP(remoteAddr)
	if ip == "" || !m.alerts.Observe("failed-http:"+ip, m.failedRequestThreshold, time.Now()) {
		return
	}
	metadata := map[string]string{"status_code": strconv.Itoa(statusCode), "threshold": strconv.Itoa(m.failedRequestThreshold)}
	m.Events.Record(SecurityEvent{Category: EventRepeatedFailures, Severity: SeverityMedium, SourceIP: ip, Description: "Repeated authorization or not-found responses were observed from this source.", Metadata: metadata})
	m.emitAlert("failed-http:"+ip, ip, "Repeated failed application requests observed.", metadata)
}

func (m *SecurityMonitor) RecordRequest(remoteAddr, method string) {
	if !isCommonMethod(method) {
		m.RecordUnexpectedMethod(remoteAddr, method)
	}
	ip := sourceIP(remoteAddr)
	if ip == "" {
		return
	}
	now := time.Now()
	m.mu.Lock()
	item, exists := m.sources[ip]
	if !exists && len(m.sources) >= m.maxSources {
		m.pruneSourcesLocked(now)
		if len(m.sources) >= m.maxSources {
			m.evictOldestSourceLocked()
		}
	}
	if item.started.IsZero() || now.Sub(item.started) >= m.window {
		item = sourceRate{started: now}
	}
	item.count++
	item.lastSeen = now
	m.sources[ip] = item
	count := item.count
	m.mu.Unlock()
	if count == m.requestRateThreshold && m.alerts.Observe("request-rate:"+ip, 1, now) {
		m.Events.Record(SecurityEvent{Category: EventAbnormalRate, Severity: SeverityMedium, SourceIP: ip, Description: "The source exceeded the configured request-rate threshold.", Metadata: map[string]string{"requests_in_window": strconv.Itoa(count)}})
		m.emitAlert("request-rate:"+ip, ip, "Abnormal request rate observed.", map[string]string{"threshold_per_window": strconv.Itoa(m.requestRateThreshold)})
	}
}

func (m *SecurityMonitor) RecordSuspiciousRequest(remoteAddr, escapedPath string) {
	for _, pattern := range suspiciousPatterns(escapedPath) {
		m.Events.Record(SecurityEvent{Category: EventSuspiciousRequest, Severity: SeverityMedium, SourceIP: sourceIP(remoteAddr), Description: "A request matched a suspicious path pattern.", Metadata: map[string]string{"pattern": pattern}})
	}
}

func (m *SecurityMonitor) RecordUnexpectedMethod(remoteAddr, method string) {
	m.Events.Record(SecurityEvent{Category: EventUnexpectedMethod, Severity: SeverityInformational, SourceIP: sourceIP(remoteAddr), Description: "A non-common or disallowed HTTP method was observed.", Metadata: map[string]string{"method": method}})
}

func (m *SecurityMonitor) pruneSourcesLocked(now time.Time) {
	for ip, item := range m.sources {
		if now.Sub(item.lastSeen) > 2*m.window {
			delete(m.sources, ip)
		}
	}
}

func (m *SecurityMonitor) evictOldestSourceLocked() {
	var oldestIP string
	var oldest time.Time
	for ip, item := range m.sources {
		if oldestIP == "" || item.lastSeen.Before(oldest) {
			oldestIP, oldest = ip, item.lastSeen
		}
	}
	delete(m.sources, oldestIP)
}

func isCommonMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return true
	default:
		return false
	}
}

func suspiciousPatterns(path string) []string {
	p := strings.ToLower(path)
	var matches []string
	if strings.Contains(p, "%00") || strings.Contains(p, "%0d") || strings.Contains(p, "%0a") {
		matches = append(matches, "encoded_control_character")
	}
	if strings.Contains(p, "../") || strings.Contains(p, "%2e%2e") || strings.Contains(p, "%252e%252e") {
		matches = append(matches, "path_traversal_sequence")
	}
	if strings.Contains(p, "<script") || strings.Contains(p, "%3cscript") {
		matches = append(matches, "script_markup_in_path")
	}
	return matches
}

func (m *SecurityMonitor) maybeAlert(key string, threshold int, ip, description string, metadata map[string]string) {
	if m.alerts.Observe(key, threshold, time.Now()) {
		m.emitAlert(key, ip, description, metadata)
	}
}

func (m *SecurityMonitor) emitAlert(key, ip, description string, metadata map[string]string) {
	m.emitAlertSeverity(key, ip, description, metadata, SeverityMedium)
}

func (m *SecurityMonitor) emitAlertSeverity(key, ip, description string, metadata map[string]string, severity EventSeverity) {
	m.mu.Lock()
	m.alertsEmitted++
	m.mu.Unlock()
	if metadata == nil {
		metadata = map[string]string{}
	}
	metadata["alert_key"] = key
	m.Events.Record(SecurityEvent{Category: EventAlert, Severity: severity, SourceIP: ip, Description: description, Metadata: metadata})
}

func (m *SecurityMonitor) Inventory() CryptoInventory {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := m.inventory
	result.TLSVersions = cloneCountMap(m.inventory.TLSVersions)
	result.KeyExchangeGroups = cloneCountMap(m.inventory.KeyExchangeGroups)
	result.PQAdoptionTrend = append([]AdoptionSample(nil), m.adoptionTrend...)
	if result.ObservedConnections > 0 {
		percent := float64(result.HybridConnections) * 100 / float64(result.ObservedConnections)
		result.PQAdoptionPercent = &percent
	}
	return result
}

func cloneCountMap(values map[string]uint64) map[string]uint64 {
	copyOf := make(map[string]uint64, len(values))
	for key, value := range values {
		copyOf[key] = value
	}
	return copyOf
}

func (m *SecurityMonitor) Summary() ThreatSummary {
	m.mu.Lock()
	result := ThreatSummary{TLSHandshakeFailures: m.tlsFailures, BackendFailures: m.backendFailures, BackendTimeouts: m.backendTimeouts, BackendResponseFailures: m.backendResponseFailures, AlertsEmitted: m.alertsEmitted}
	m.mu.Unlock()
	result.Events = m.Events.Summary()
	return result
}

type upstreamSourceKey struct{}
