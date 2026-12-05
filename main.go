// PQ Shield Proxy
//
// Terminates client TLS using TLS 1.3 and hybrid X25519MLKEM768 key exchange
// when supported by the client and Go runtime, then forwards requests to a
// configured backend.
//
// Client --(TLS 1.3 / optional hybrid KEX)--> PQ Shield --> Backend
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed dashboard.html
var dashboardHTML []byte

// Config is loaded from a JSON file (see config.example.json).
type Config struct {
	Listen               string `json:"listen"`
	Backend              string `json:"backend"`
	CertFile             string `json:"cert_file"`
	KeyFile              string `json:"key_file"`
	Policy               string `json:"policy"`
	AllowInsecureBackend bool   `json:"allow_insecure_backend"`
}

func (c *Config) applyDefaults() {
	if c.Listen == "" {
		c.Listen = ":8443"
	}
	if c.Backend == "" {
		c.Backend = "https://127.0.0.1:5000"
	}
	if c.Policy == "" {
		c.Policy = "allow_classical"
	}
}

func (c *Config) validate() error {
	if c.Policy != "allow_classical" && c.Policy != "require_pq" {
		return fmt.Errorf("policy must be %q or %q, got %q", "allow_classical", "require_pq", c.Policy)
	}

	backend, err := url.Parse(c.Backend)
	if err != nil {
		// url.Parse includes the supplied URL in its error; configuration URLs
		// can contain sensitive path or query values.
		return errors.New("bad backend URL syntax")
	}
	if !backend.IsAbs() || backend.Host == "" || backend.Opaque != "" {
		return errors.New("backend must be an absolute URL with a host")
	}
	if backend.Scheme != "https" && backend.Scheme != "http" {
		return errors.New("backend URL scheme must be http or https")
	}
	if backend.User != nil {
		return errors.New("backend URL must not contain embedded credentials")
	}
	if backend.Fragment != "" {
		return errors.New("backend URL must not contain a fragment")
	}
	if backend.Scheme == "http" && !c.AllowInsecureBackend {
		return errors.New("plain HTTP backend is disabled; use HTTPS or explicitly set allow_insecure_backend to true for a trusted local network")
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		return errors.New("cert_file and key_file must be set together")
	}
	return nil
}

// StatsSnapshot is a consistent copy of the counters.
type StatsSnapshot struct {
	Started          time.Time      `json:"started"`
	Total            int            `json:"total_requests"`
	PQ               int            `json:"pq_protected"`
	Classical        int            `json:"classical_only"`
	ByGroup          map[string]int `json:"by_key_exchange_group"`
	Policy           string         `json:"policy"`
	TLSVersion       string         `json:"tls_version"`
	Backend          string         `json:"backend"`
	BackendStatus    string         `json:"backend_status"`
	BackendCheckedAt time.Time      `json:"backend_checked_at,omitempty"`
}

// Stats counts requests by the key-exchange group negotiated on the client
// connection. It does not count unique users or TLS handshakes.
type Stats struct {
	mu   sync.Mutex
	data StatsSnapshot
}

func newStats() *Stats {
	return &Stats{data: StatsSnapshot{
		Started:       time.Now().UTC(),
		ByGroup:       map[string]int{},
		BackendStatus: "awaiting_request",
	}}
}

func (s *Stats) setSystemInfo(policy, backend string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Policy = policy
	s.data.TLSVersion = "TLS 1.3 minimum"
	s.data.Backend = backend
}

func (s *Stats) recordBackendResult(available bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if available {
		s.data.BackendStatus = "connected"
	} else {
		s.data.BackendStatus = "unavailable"
	}
	s.data.BackendCheckedAt = time.Now().UTC()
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
	cp.ByGroup = make(map[string]int, len(s.data.ByGroup))
	for group, count := range s.data.ByGroup {
		cp.ByGroup[group] = count
	}
	return cp
}

// groupInfo returns the negotiated key-exchange group and whether it is PQ.
func groupInfo(r *http.Request) (string, bool) {
	if r.TLS == nil {
		return "none", false
	}
	name := r.TLS.CurveID.String()
	return name, strings.Contains(name, "MLKEM")
}

func safeBackendAddress(target *url.URL) string {
	if target == nil {
		return ""
	}
	return target.Scheme + "://" + target.Host
}

func requireReadOnlyMethod(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

// newHandler builds the reverse proxy plus the dashboard and stats endpoints.
func newHandler(cfg *Config, stats *Stats) (http.Handler, error) {
	target, err := url.Parse(cfg.Backend)
	if err != nil {
		return nil, err
	}
	// Only expose the backend scheme and authority. Paths and query parameters
	// can contain deployment-specific or sensitive values.
	stats.setSystemInfo(cfg.Policy, safeBackendAddress(target))

	// The default TLS verification behavior is retained. In particular, do not
	// set InsecureSkipVerify: HTTPS upstream certificates must validate.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	transport.TLSHandshakeTimeout = 10 * time.Second
	transport.ResponseHeaderTimeout = 30 * time.Second
	transport.ExpectContinueTimeout = 1 * time.Second

	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			// Do not let client-supplied forwarding metadata be mistaken for
			// values asserted by this proxy.
			for header := range pr.Out.Header {
				lower := strings.ToLower(header)
				if lower == "forwarded" || lower == "x-real-ip" || strings.HasPrefix(lower, "x-forwarded-") {
					delete(pr.Out.Header, header)
				}
			}
			pr.SetXForwarded()

			group, pq := groupInfo(pr.In)
			// Replace client-supplied values rather than trusting spoofable headers.
			pr.Out.Header.Set("X-PQ-Shield-Group", group)
			pr.Out.Header.Set("X-PQ-Shield-PQ", fmt.Sprint(pq))
		},
		ModifyResponse: func(resp *http.Response) error {
			stats.recordBackendResult(true)
			if resp.Request != nil {
				resp.Header.Set("X-PQ-Shield", resp.Request.Header.Get("X-PQ-Shield-Group"))
			}
			resp.Header.Set("X-Content-Type-Options", "nosniff")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, proxyErr error) {
			if !errors.Is(proxyErr, context.Canceled) {
				stats.recordBackendResult(false)
			}
			// Transport errors can include the complete upstream URL, including
			// paths and query values. Log only the error type.
			log.Printf("backend request failed (%T)", proxyErr)
			http.Error(w, "backend unavailable", http.StatusBadGateway)
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/__pqshield/stats", func(w http.ResponseWriter, r *http.Request) {
		if !requireReadOnlyMethod(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(stats.snapshot()); err != nil {
			log.Printf("could not encode stats response: %v", err)
		}
	})
	mux.HandleFunc("/__pqshield/{$}", func(w http.ResponseWriter, r *http.Request) {
		if !requireReadOnlyMethod(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		_, _ = w.Write(dashboardHTML)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		group, pq := groupInfo(r)
		stats.record(group, pq)
		log.Printf("%s %s kex=%s pq=%v", r.RemoteAddr, r.Method, group, pq)
		proxy.ServeHTTP(w, r)
	})
	return mux, nil
}

// newTLSConfig builds the public-facing TLS settings.
func newTLSConfig(cfg *Config) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS13}

	switch cfg.Policy {
	case "require_pq":
		tc.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	default:
		tc.CurvePreferences = []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
		}
	}

	var cert tls.Certificate
	var err error
	if cfg.CertFile != "" {
		cert, err = tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	} else {
		log.Println("WARNING: using a self-signed development certificate; do not use this certificate in production")
		cert, err = selfSignedCert()
	}
	if err != nil {
		return nil, err
	}
	if err := validateServerCertificate(cert, time.Now()); err != nil {
		return nil, err
	}
	tc.Certificates = []tls.Certificate{cert}
	return tc, nil
}

func validateServerCertificate(cert tls.Certificate, now time.Time) error {
	if len(cert.Certificate) == 0 {
		return errors.New("server certificate contains no certificate")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parsing server certificate: %w", err)
	}
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("server certificate is not valid before %s", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return fmt.Errorf("server certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("server certificate does not allow digital signatures")
	}
	if len(leaf.ExtKeyUsage) > 0 || len(leaf.UnknownExtKeyUsage) > 0 {
		serverAuth := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
				serverAuth = true
				break
			}
		}
		if !serverAuth {
			return errors.New("server certificate is not valid for server authentication")
		}
	}
	return nil
}

func serveUntilShutdown(ctx context.Context, srv *http.Server, serve func() error) error {
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- serve()
	}()

	select {
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			_ = srv.Close()
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		err := <-serveErr
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func selfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: "pq-shield-dev"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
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
		log.Fatalf("tls config error: %v", err)
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	target, _ := url.Parse(cfg.Backend) // loadConfig validated this URL.
	log.Printf("PQ Shield listening on %s -> %s (policy: %s)", cfg.Listen, safeBackendAddress(target), cfg.Policy)
	log.Printf("dashboard at https://<host>%s/__pqshield/", cfg.Listen)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serveUntilShutdown(ctx, srv, func() error {
		return srv.ListenAndServeTLS("", "")
	}); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
