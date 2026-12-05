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
	mu        sync.Mutex
	events    []SecurityEvent
	maxEvents int
	retention time.Duration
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
	return &EventStore{maxEvents: maxEvents, retention: retention}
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

func (s *EventStore) pruneLocked(now time.Time) {
	cutoff := now.Add(-s.retention)
	oldLen := len(s.events)
	kept := s.events[:0]
	for _, event := range s.events {
		if !event.Timestamp.Before(cutoff) {
			kept = append(kept, event)
		}
	}
	s.events = kept
	clear(s.events[len(s.events):oldLen])
	if excess := len(s.events) - s.maxEvents; excess > 0 {
		newLen := len(s.events) - excess
		copy(s.events, s.events[excess:])
		clear(s.events[newLen:])
		s.events = s.events[:newLen]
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
	events, _ := s.List(s.maxEvents, 0)
	result := EventSummary{Total: len(events), BySeverity: map[EventSeverity]int{}, ByCategory: map[EventCategory]int{}}
	for _, event := range events {
		result.BySeverity[event.Severity]++
		result.ByCategory[event.Category]++
	}
	return result
}
