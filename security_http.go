package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
)

type eventPage struct {
	Items  []SecurityEvent `json:"items"`
	Total  int             `json:"total"`
	Limit  int             `json:"limit"`
	Offset int             `json:"offset"`
}

func operationalPrefixes(cidrs []string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, value := range cidrs {
		if prefix, err := netip.ParsePrefix(value); err == nil {
			prefixes = append(prefixes, prefix.Masked())
		}
	}
	return prefixes
}

func operationalAccessAllowed(remoteAddr string, prefixes []netip.Prefix) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return false
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	address = address.Unmap()
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func operationalDenied(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.Error(w, "operational endpoint access denied", http.StatusForbidden)
}

func securityAPIHandler(monitor *SecurityMonitor, prefixes []netip.Prefix) http.Handler {
	mux := http.NewServeMux()
	guard := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !operationalAccessAllowed(r.RemoteAddr, prefixes) {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				writeAPIError(w, http.StatusForbidden, "operational endpoint access denied")
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				monitor.RecordUnexpectedMethod(r.RemoteAddr, r.Method)
				w.Header().Set("Allow", "GET, HEAD")
				writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			if !requireReadOnlyMethod(w, r) {
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			next(w, r)
		}
	}
	mux.HandleFunc("/__pqshield/security/events", guard(func(w http.ResponseWriter, r *http.Request) {
		limit, offset, ok := parseEventPage(r)
		if !ok {
			writeAPIError(w, http.StatusBadRequest, "invalid pagination parameters")
			return
		}
		items, total := monitor.Events.List(limit, offset)
		writeJSON(w, eventPage{Items: items, Total: total, Limit: limit, Offset: offset})
	}))
	mux.HandleFunc("/__pqshield/security/event-stats", guard(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, monitor.Summary())
	}))
	mux.HandleFunc("/__pqshield/security/inventory", guard(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, monitor.Inventory())
	}))
	mux.HandleFunc("/__pqshield/security/summary", guard(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, monitor.Summary())
	}))
	mux.HandleFunc("/__pqshield/security/", guard(func(w http.ResponseWriter, _ *http.Request) {
		writeAPIError(w, http.StatusNotFound, "security endpoint not found")
	}))
	return mux
}

func parseEventPage(r *http.Request) (int, int, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return 0, 0, false
	}
	for key, values := range query {
		if (key != "limit" && key != "offset") || len(values) != 1 {
			return 0, 0, false
		}
	}
	limit, offset := 50, 0
	if value := query.Get("limit"); value != "" {
		limit, err = strconv.Atoi(value)
		if err != nil || limit < 1 || limit > 200 {
			return 0, 0, false
		}
	}
	if value := query.Get("offset"); value != "" {
		offset, err = strconv.Atoi(value)
		if err != nil || offset < 0 || offset > 1_000_000 {
			return 0, 0, false
		}
	}
	return limit, offset, true
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		return
	}
}

func writeAPIError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}
