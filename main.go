// PQ Shield Proxy
//
// Sits in front of a legacy (classical-only) server and terminates TLS using
// hybrid post-quantum key exchange (X25519MLKEM768), then forwards requests
// to the backend unchanged.
//
//	Client --(hybrid ML-KEM TLS)--> PQ Shield --(plain/classical)--> Legacy server
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

//go:embed dashboard.html
var dashboardHTML []byte

// Config is loaded from a JSON file (see config.example.json).
type Config struct {
	Listen   string `json:"listen"`    // address the proxy listens on, e.g. ":8443"
	Backend  string `json:"backend"`   // legacy server to protect, e.g. "http://127.0.0.1:5000"
	CertFile string `json:"cert_file"` // TLS certificate (leave empty for a self-signed dev cert)
	KeyFile  string `json:"key_file"`  // TLS private key
	Policy   string `json:"policy"`    // "allow_classical" or "require_pq"
}

func (c *Config) applyDefaults() {
	if c.Listen == "" {
		c.Listen = ":8443"
	}
	if c.Backend == "" {
		c.Backend = "http://127.0.0.1:5000"
	}
	if c.Policy == "" {
		c.Policy = "allow_classical"
	}
}

func (c *Config) validate() error {
	if c.Policy != "allow_classical" && c.Policy != "require_pq" {
		return fmt.Errorf("policy must be \"allow_classical\" or \"require_pq\", got %q", c.Policy)
	}
	if _, err := url.Parse(c.Backend); err != nil {
		return fmt.Errorf("bad backend URL: %w", err)
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		return fmt.Errorf("cert_file and key_file must be set together")
	}
	return nil
}

// StatsSnapshot is a lock-free copy of the counters, safe to print or return as JSON.
type StatsSnapshot struct {
	Started   time.Time      `json:"started"`
	Total     int            `json:"total_requests"`
	PQ        int            `json:"pq_protected"`
	Classical int            `json:"classical_only"`
	ByGroup   map[string]int `json:"by_key_exchange_group"`
}

// Stats counts how many requests were protected by post-quantum key exchange.
type Stats struct {
	mu   sync.Mutex
	data StatsSnapshot
}

func newStats() *Stats {
	return &Stats{data: StatsSnapshot{Started: time.Now().UTC(), ByGroup: map[string]int{}}}
}

func (s *Stats) record(group string, pq bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Total++
	s.data.ByGroup[group]++
	if pq {
		s.data.PQ++
	} else {
		s.data.Classical++
	}
}

func (s *Stats) snapshot() StatsSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.data
	cp.ByGroup = map[string]int{}
	for k, v := range s.data.ByGroup {
		cp.ByGroup[k] = v
	}
	return cp
}

// groupInfo returns the negotiated key-exchange group name and whether it is post-quantum.
func groupInfo(r *http.Request) (string, bool) {
	if r.TLS == nil {
		return "none", false
	}
	name := r.TLS.CurveID.String()
	return name, strings.Contains(name, "MLKEM")
}

// newHandler builds the reverse proxy plus the stats endpoint.
func newHandler(cfg *Config, stats *Stats) (http.Handler, error) {
	target, err := url.Parse(cfg.Backend)
	if err != nil {
		return nil, err
	}

	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.SetXForwarded()
			group, pq := groupInfo(pr.In)
			// Tell the legacy backend how the client connection was protected.
			pr.Out.Header.Set("X-PQ-Shield-Group", group)
			pr.Out.Header.Set("X-PQ-Shield-PQ", fmt.Sprint(pq))
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Set("X-PQ-Shield", resp.Request.Header.Get("X-PQ-Shield-Group"))
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("backend error: %v", err)
			http.Error(w, "backend unavailable", http.StatusBadGateway)
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/__pqshield/stats", func(w http.ResponseWriter, r *http.Request) {
		snap := stats.snapshot()
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(&snap)
	})
	mux.HandleFunc("/__pqshield/{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(dashboardHTML)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		group, pq := groupInfo(r)
		stats.record(group, pq)
		log.Printf("%s %s %s kex=%s pq=%v", r.RemoteAddr, r.Method, r.URL.Path, group, pq)
		proxy.ServeHTTP(w, r)
	})
	return mux, nil
}

// newTLSConfig builds the TLS settings that make this a "shield".
func newTLSConfig(cfg *Config) (*tls.Config, error) {
	tc := &tls.Config{
		MinVersion: tls.VersionTLS13, // hybrid key exchange needs TLS 1.3
	}

	switch cfg.Policy {
	case "require_pq":
		// Only the hybrid group is allowed: classical-only clients are rejected.
		tc.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	default:
		// Prefer hybrid, but let older clients fall back to classical.
		tc.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	}

	var cert tls.Certificate
	var err error
	if cfg.CertFile != "" {
		cert, err = tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	} else {
		log.Println("no cert_file/key_file set: using a SELF-SIGNED dev certificate (not for production)")
		cert, err = selfSignedCert()
	}
	if err != nil {
		return nil, err
	}
	tc.Certificates = []tls.Certificate{cert}
	return tc, nil
}

func selfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "pq-shield-dev"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func loadConfig(path string) (*Config, error) {
	cfg := &Config{}
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", path, err)
		}
	}
	cfg.applyDefaults()
	return cfg, cfg.validate()
}

func main() {
	configPath := flag.String("config", "", "path to JSON config file (optional)")
	flag.Parse()

	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	stats := newStats()
	handler, err := newHandler(cfg, stats)
	if err != nil {
		log.Fatalf("handler error: %v", err)
	}
	tlsCfg, err := newTLSConfig(cfg)
	if err != nil {
		log.Fatalf("tls error: %v", err)
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("PQ Shield listening on %s -> %s (policy: %s)", cfg.Listen, cfg.Backend, cfg.Policy)
	log.Printf("dashboard at https://<host>%s/__pqshield/", cfg.Listen)
	// Certificates are already in TLSConfig, so file arguments stay empty.
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
