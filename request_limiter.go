package main

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const maxIPLimitEntries = 65536

type ipLimitState struct {
	windowStart       time.Time
	requests          int
	activeConnections int
	lastSeen          time.Time
}

type connectionAdmission struct {
	allowed bool
}

type connectionAdmissionKey struct{}

// IPLimiter bounds both per-source request counters and live connection state.
// It returns a fail-closed 429 decision when the bounded table is full.
type IPLimiter struct {
	mu                       sync.Mutex
	requestsPerWindow        int
	window                   time.Duration
	maxConcurrentConnections int
	states                   map[string]*ipLimitState
	connections              map[net.Conn]string
	lastPrune                time.Time
}

func newIPLimiter(cfg *Config) *IPLimiter {
	if cfg.RateLimitRequests == 0 && cfg.MaxConcurrentConnectionsPerIP == 0 {
		return nil
	}
	window, _ := time.ParseDuration(cfg.RateLimitWindow)
	return &IPLimiter{
		requestsPerWindow:        cfg.RateLimitRequests,
		window:                   window,
		maxConcurrentConnections: cfg.MaxConcurrentConnectionsPerIP,
		states:                   make(map[string]*ipLimitState),
		connections:              make(map[net.Conn]string),
	}
}

func (l *IPLimiter) AllowRequest(r *http.Request) bool {
	return l.AllowRequestAt(r, time.Now())
}

func (l *IPLimiter) AllowRequestAt(r *http.Request, now time.Time) bool {
	if l == nil {
		return true
	}
	if l.maxConcurrentConnections > 0 {
		admission, ok := r.Context().Value(connectionAdmissionKey{}).(connectionAdmission)
		if !ok || !admission.allowed {
			return false
		}
	}
	if l.requestsPerWindow == 0 {
		return true
	}

	ip, ok := limiterSourceIP(r.RemoteAddr)
	if !ok {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	state := l.stateForIPLocked(ip, now)
	if state == nil {
		return false
	}
	if state.windowStart.IsZero() || now.Sub(state.windowStart) >= l.window {
		state.windowStart = now
		state.requests = 0
	}
	state.lastSeen = now
	if state.requests >= l.requestsPerWindow {
		return false
	}
	state.requests++
	return true
}

func (l *IPLimiter) ConnContext(ctx context.Context, conn net.Conn) context.Context {
	if l == nil || l.maxConcurrentConnections == 0 {
		return ctx
	}
	ip, ok := limiterSourceIP(conn.RemoteAddr().String())
	if !ok {
		return context.WithValue(ctx, connectionAdmissionKey{}, connectionAdmission{})
	}

	now := time.Now()
	l.mu.Lock()
	state := l.stateForIPLocked(ip, now)
	allowed := state != nil && state.activeConnections < l.maxConcurrentConnections && len(l.connections) < maxIPLimitEntries
	if allowed {
		state.activeConnections++
		state.lastSeen = now
		l.connections[conn] = ip
	}
	l.mu.Unlock()
	return context.WithValue(ctx, connectionAdmissionKey{}, connectionAdmission{allowed: allowed})
}

func (l *IPLimiter) ConnState(conn net.Conn, state http.ConnState) {
	if l == nil || (state != http.StateClosed && state != http.StateHijacked) {
		return
	}
	l.mu.Lock()
	ip, tracked := l.connections[conn]
	if tracked {
		delete(l.connections, conn)
		if entry := l.states[ip]; entry != nil {
			entry.activeConnections--
			if entry.activeConnections == 0 && l.requestsPerWindow == 0 {
				delete(l.states, ip)
			}
		}
	}
	l.mu.Unlock()
}

func (l *IPLimiter) stateForIPLocked(ip string, now time.Time) *ipLimitState {
	if state := l.states[ip]; state != nil {
		return state
	}
	if len(l.states) >= maxIPLimitEntries {
		if l.lastPrune.IsZero() || now.Sub(l.lastPrune) >= l.window {
			l.pruneIdleStatesLocked(now)
			l.lastPrune = now
		}
		if len(l.states) >= maxIPLimitEntries {
			return nil
		}
	}
	state := &ipLimitState{lastSeen: now}
	l.states[ip] = state
	return state
}

func (l *IPLimiter) pruneIdleStatesLocked(now time.Time) {
	for ip, state := range l.states {
		if state.activeConnections > 0 {
			continue
		}
		if l.requestsPerWindow == 0 || now.Sub(state.lastSeen) >= l.window {
			delete(l.states, ip)
		}
	}
}

func limiterSourceIP(remoteAddr string) (string, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return "", false
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return "", false
	}
	return address.Unmap().String(), true
}
