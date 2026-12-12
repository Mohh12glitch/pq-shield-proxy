package main

import (
	"crypto/rand"
	"encoding/hex"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type EventSeverity string

const (
	SeverityCritical      EventSeverity = "Critical"
	SeverityHigh          EventSeverity = "High"
	SeverityMedium        EventSeverity = "Medium"
	SeverityLow           EventSeverity = "Low"
	SeverityInformational EventSeverity = "Informational"
)

type EventCategory string

const (
	EventTLSHandshakeFailure    EventCategory = "tls_handshake_failure"
	EventClassicalConnection    EventCategory = "classical_connection"
	EventBackendFailure         EventCategory = "backend_connection_failure"
	EventBackendTimeout         EventCategory = "backend_timeout"
	EventBackendResponseFailure EventCategory = "backend_response_failure"
	EventSuspiciousRequest      EventCategory = "suspicious_request_pattern"
	EventRepeatedFailures       EventCategory = "repeated_failed_requests"
	EventUnexpectedMethod       EventCategory = "unexpected_http_method"
	EventAbnormalRate           EventCategory = "abnormal_request_rate"
	EventAlert                  EventCategory = "alert"
)

type SecurityEvent struct {
	ID          string            `json:"id"`
	Timestamp   time.Time         `json:"timestamp"`
	Category    EventCategory     `json:"category"`
	Severity    EventSeverity     `json:"severity"`
	SourceIP    string            `json:"source_ip,omitempty"`
	Description string            `json:"description"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

type EventSummary struct {
	Total      int                   `json:"total"`
	BySeverity map[EventSeverity]int `json:"by_severity"`
	ByCategory map[EventCategory]int `json:"by_category"`
}

type EventStore struct {
	mu             sync.Mutex
	events         []SecurityEvent
	severityCounts map[EventSeverity]int
	categoryCounts map[EventCategory]int
	maxEvents      int
	retention      time.Duration
}

var fallbackEventID atomic.Uint64

func newEventID() string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "local-" + strconv.FormatInt(time.Now().UTC().UnixNano(), 10) + "-" + strconv.FormatUint(fallbackEventID.Add(1), 10)
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	return hex.EncodeToString(id[:4]) + "-" + hex.EncodeToString(id[4:6]) + "-" + hex.EncodeToString(id[6:8]) + "-" + hex.EncodeToString(id[8:10]) + "-" + hex.EncodeToString(id[10:])
}

func NewEventStore(maxEvents int, retention time.Duration) *EventStore {
	if maxEvents < 1 {
		maxEvents = 1
	}
	if retention <= 0 {
		retention = 24 * time.Hour
	}
	return &EventStore{
		maxEvents:      maxEvents,
		retention:      retention,
		severityCounts: make(map[EventSeverity]int),
		categoryCounts: make(map[EventCategory]int),
	}
}

func cloneEvent(event SecurityEvent) SecurityEvent {
	if event.Metadata != nil {
		metadata := make(map[string]string, min(len(event.Metadata), 16))
		count := 0
		for key, value := range event.Metadata {
			if count >= 16 {
				break
			}
			metadata[truncate(key, 64)] = truncate(value, 256)
			count++
		}
		event.Metadata = metadata
	}
	event.SourceIP = truncate(event.SourceIP, 64)
	event.Description = truncate(event.Description, 512)
	return event
}

func truncate(value string, maxLength int) string {
	if len(value) <= maxLength {
		return value
	}
	return value[:maxLength]
}

// severityRank orders severities for eviction; higher is more important.
func severityRank(severity EventSeverity) int {
	switch severity {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInformational:
		return 1
	default:
		return 0
	}
}

func (s *EventStore) addCountsLocked(event SecurityEvent) {
	s.severityCounts[event.Severity]++
	s.categoryCounts[event.Category]++
}

func (s *EventStore) removeCountsLocked(event SecurityEvent) {
	if count := s.severityCounts[event.Severity]; count <= 1 {
		delete(s.severityCounts, event.Severity)
	} else {
		s.severityCounts[event.Severity] = count - 1
	}
	if count := s.categoryCounts[event.Category]; count <= 1 {
		delete(s.categoryCounts, event.Category)
	} else {
		s.categoryCounts[event.Category] = count - 1
	}
}

func (s *EventStore) removeAtLocked(index int) {
	event := s.events[index]
	s.removeCountsLocked(event)
	if index == 0 {
		// The common case: the oldest event is also the lowest severity.
		// Dropping the front of the slice is O(1) and the array is compacted
		// naturally as append reallocates.
		s.events[0] = SecurityEvent{}
		s.events = s.events[1:]
		return
	}
	copy(s.events[index:], s.events[index+1:])
	last := len(s.events) - 1
	s.events[last] = SecurityEvent{}
	s.events = s.events[:last]
}

// evictLowestSeverityLocked removes one event: the oldest event at the lowest
// severity present. Events are time-ordered, so the first match at that
// severity is the oldest. This keeps a flood of low-severity events from
// erasing high-severity evidence. The per-severity counts avoid scanning the
// whole store just to find which severity is lowest.
func (s *EventStore) evictLowestSeverityLocked() {
	if len(s.events) == 0 {
		return
	}
	lowest := EventSeverity("")
	lowestRank := int(^uint(0) >> 1)
	for severity := range s.severityCounts {
		if rank := severityRank(severity); rank < lowestRank {
			lowestRank = rank
			lowest = severity
		}
	}
	for index := range s.events {
		if s.events[index].Severity != lowest {
			continue
		}
		s.removeAtLocked(index)
		return
	}
	// Counts always match the stored events; fall back defensively.
	s.removeAtLocked(0)
}

// pruneExpiredLocked drops expired events from the front only. Events are kept
// in ascending timestamp order, so no full scan is needed.
func (s *EventStore) pruneExpiredLocked(now time.Time) {
	cutoff := now.Add(-s.retention)
	expired := 0
	for expired < len(s.events) && s.events[expired].Timestamp.Before(cutoff) {
		s.removeCountsLocked(s.events[expired])
		s.events[expired] = SecurityEvent{}
		expired++
	}
	if expired > 0 {
		s.events = s.events[expired:]
	}
}

func (s *EventStore) pruneLocked(now time.Time) {
	s.pruneExpiredLocked(now)
	for len(s.events) > s.maxEvents {
		s.evictLowestSeverityLocked()
	}
}

func (s *EventStore) Record(event SecurityEvent) SecurityEvent {
	event.ID = newEventID()
	if !event.Timestamp.IsZero() {
		event.Timestamp = event.Timestamp.UTC()
	}
	event = cloneEvent(event)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if event.Timestamp.IsZero() {
		event.Timestamp = now
	}
	s.pruneLocked(now)
	index := sort.Search(len(s.events), func(i int) bool { return !s.events[i].Timestamp.Before(event.Timestamp) })
	s.events = append(s.events, SecurityEvent{})
	copy(s.events[index+1:], s.events[index:])
	s.events[index] = event
	s.addCountsLocked(event)
	s.pruneLocked(now)
	return cloneEvent(event)
}

// List returns newest-first events and a total that is safe for pagination.
func (s *EventStore) List(limit, offset int) ([]SecurityEvent, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(time.Now().UTC())
	total := len(s.events)
	if offset >= total {
		return []SecurityEvent{}, total
	}
	end := total - offset
	start := end - limit
	if start < 0 {
		start = 0
	}
	result := make([]SecurityEvent, 0, end-start)
	for i := end - 1; i >= start; i-- {
		result = append(result, cloneEvent(s.events[i]))
	}
	return result, total
}

func (s *EventStore) Summary() EventSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(time.Now().UTC())
	result := EventSummary{
		Total:      len(s.events),
		BySeverity: make(map[EventSeverity]int, len(s.severityCounts)),
		ByCategory: make(map[EventCategory]int, len(s.categoryCounts)),
	}
	for severity, count := range s.severityCounts {
		result.BySeverity[severity] = count
	}
	for category, count := range s.categoryCounts {
		result.ByCategory[category] = count
	}
	return result
}
