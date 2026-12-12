# AGENTS.md — PQ Shield Proxy

Instructions for AI coding agents (opencode, Claude Code, Codex, Cursor and similar). Read all of it before changing anything.

## 1. Quick facts

- **What:** a Go reverse proxy that terminates client TLS 1.3 and prefers the hybrid post-quantum key exchange `X25519MLKEM768` (ML-KEM, FIPS 203, plus X25519), then forwards to an unchanged legacy backend.
- **Flow:** `Client --(TLS 1.3, hybrid KEX if supported)--> PQ Shield --(http:// or https://)--> Backend`
- **Stack:** Go 1.27.5+, standard library only, a single `main` package. No third-party dependencies.
- **Test command:** `go test ./...` (must pass before every commit).
- **Default port:** `:8443`. Dashboard at `/__pqshield/`, JSON stats at `/__pqshield/stats`.
- **Branch:** `master`. Repo: https://github.com/Mohh12glitch/pq-shield-proxy
- **License:** MIT, copyright holder Mohit Kumar Yadav (see `LICENSE`).

**Honesty rule.** The proxy gives post-quantum *key exchange* only. Certificates and signatures are still classical, because post-quantum certificates do not exist in the Web PKI yet. Never write docs, UI text, comments or commit messages claiming "fully quantum-safe" or "post-quantum authentication". "PQ protected" means the key exchange was hybrid ML-KEM, nothing more.

## 2. Working with the owner

The owner (Mohit) does not write code. They read what you did and decide what happens next. You write the code.

After every change, tell them in plain language:
1. what you changed and why,
2. how to check it (exact commands),
3. what the next step is.

Style rules:
- Give instructions as numbered steps in plain text, one command per line. Do not use stepper or card UIs.
- Whenever you point them to something to find, install or read, include the link.
- Their machine runs Arch-based Linux (CachyOS), so use `pacman` for system packages.
- If a request is ambiguous or touches security behaviour, ask one short question first. Do not guess.

## 3. Repository layout

| File | Purpose |
| --- | --- |
| `main.go` | Configuration, TLS setup, reverse proxy, request stats and startup |
| `security_events.go` | Event schema, bounded concurrent event storage with incremental pruning, severity-aware eviction and maintained summary counts |
| `threat_monitor.go` | TLS inventory, threat detectors, alert thresholds/cooldowns (windows pruned at most once per window) and connection tracking |
| `security_http.go` | CIDR authorization and JSON security APIs |
| `security_log.go` | Structured recording of HTTP server TLS handshake failures, panics and internal errors with a length-capped detail |
| `request_limiter.go` | Bounded per-IP request-window and concurrent public connection limits |
| `metrics.go` | CIDR-protected Prometheus text metrics without request-specific labels |
| `scan.go` | Outbound `scan` subcommand: TLS version, key-exchange group, hybrid detection and certificate details |
| `main_test.go`, `security_test.go` | Proxy/TLS integration tests and event, alert, API and inventory tests |
| `performance_test.go` | Proxy throughput, TLS handshake and security-monitoring benchmarks |
| `PERFORMANCE.md` | Reproducible local performance notes and measured results |
| `RELEASE_CHECKLIST.md` | Manual release validation checklist |
| `dashboard.html` | Live dashboard, embedded into the binary with `//go:embed` |
| `config.example.json` | Backward-compatible local development config |
| `config.development.example.json` | Local development config |
| `config.production.example.json` | Production-oriented HTTPS config template |
| `Dockerfile`, `docker-compose.yml` | Minimal container image and local demo stack |
| `.dockerignore` | Excludes local metadata, docs and secret files from Docker build context |
| `.github/workflows/` | CI and security-scanning workflows |
| `go.mod` | `module pq-shield-proxy`, `go 1.27.4`, `toolchain go1.27.5` |
| `README.md` | User-facing docs |
| `SECURITY.md` | Security model and deployment checklist |
| `LICENSE` | MIT license, holder Mohit Kumar Yadav |
| `.gitignore` | Keeps binaries, keys, certificates and local configs out of git |

`config.example.json` currently contains:

```json
{
  "listen": ":8443",
  "admin_listen": "",
  "backend": "http://127.0.0.1:5000",
  "cert_file": "",
  "key_file": "",
  "policy": "allow_classical",
  "allow_insecure_backend": true,
  "preserve_host": false,
  "backend_ca_file": "",
  "health_check_path": "/",
  "health_check_method": "HEAD",
  "health_check_timeout": "3s",
  "backend_response_header_timeout": "30s",
  "backend_max_conns_per_host": 256,
  "backend_max_idle_conns_per_host": 32,
  "rate_limit_requests": 0,
  "rate_limit_window": "1m",
  "max_concurrent_connections_per_ip": 0,
  "operational_allowed_cidrs": ["127.0.0.1/32", "::1/128"],
  "security_event_retention": "24h",
  "security_event_max": 2000,
  "security_window": "1m",
  "alert_cooldown": "5m",
  "classical_alert_threshold": 1,
  "tls_failure_alert_threshold": 5,
  "backend_failure_alert_threshold": 3,
  "failed_request_threshold": 5,
  "request_rate_threshold": 120
}
```

## 4. Commands

```
go test ./...
go test -race ./...
go vet ./...
gofmt -l .                              # must print nothing
go build -o pq-shield .
./pq-shield -config config.example.json
```

Manual end-to-end check (dev mode uses a self-signed certificate, hence `-k`):

1. Start any backend: `python3 -m http.server 5000`
2. Start the shield: `go run . -config config.example.json`
3. Hybrid client, should succeed: `curl -k --curves X25519MLKEM768 https://localhost:8443/`
4. Classical client, should succeed in `allow_classical` and fail in `require_pq`: `curl -k --curves X25519 https://localhost:8443/`
5. Stats: `curl -k https://localhost:8443/__pqshield/stats`
6. Optional, needs OpenSSL 3.5+: `openssl s_client -groups X25519MLKEM768 -connect localhost:8443`

Scan any HTTPS server (verification stays on; `--json` for scripting):

```
./pq-shield scan example.com:443
./pq-shield scan --json example.com
```

To test `require_pq`, copy the example config to a new file, change `policy`, and delete that file afterwards (see section 8).

## 5. Configuration reference

| Field | Meaning | Default |
| --- | --- | --- |
| `listen` | Public TLS listener address | `:8443` |
| `admin_listen` | Optional TLS listener for dashboard, stats, health and security APIs. Empty keeps them on the public listener. | empty |
| `backend` | Absolute `http://` or `https://` URL | `https://127.0.0.1:5000` |
| `cert_file`, `key_file` | Listener certificate and key. Set both or neither. Neither gives a self-signed dev certificate (30 days, `localhost`, `127.0.0.1`, `::1`) | empty |
| `policy` | `allow_classical` or `require_pq` | `allow_classical` |
| `allow_insecure_backend` | Must be `true` to allow an `http://` backend | `false` |
| `preserve_host` | Send the client's `Host` to the backend instead of the backend URL's address; TLS verification still uses the backend URL | `false` |
| `backend_ca_file` | Optional PEM CA bundle appended to system roots for HTTPS backends | empty |
| `health_check_path` | Backend path probed by `/__pqshield/readyz`, with no query or fragment | `/` |
| `health_check_method` | `GET` or `HEAD` used by `/__pqshield/readyz` | `HEAD` |
| `health_check_timeout` | Active readiness probe timeout, maximum 30 seconds | `3s` |
| `backend_response_header_timeout` | Maximum wait for upstream response headers, maximum 5 minutes | `30s` |
| `backend_max_conns_per_host` | Maximum active upstream connections per host, 1–100000 | `256` |
| `backend_max_idle_conns_per_host` | Maximum retained idle upstream connections per host; 1–`backend_max_conns_per_host` | `32` |
| `rate_limit_requests` | Maximum requests from one source IP per `rate_limit_window`; 0 disables the limit | `0` |
| `rate_limit_window` | Fixed window for the per-IP request limit, maximum one hour | `1m` |
| `max_concurrent_connections_per_ip` | Maximum active public TCP connections from one source IP; 0 disables the limit | `0` |
| `operational_allowed_cidrs` | Peer IP ranges allowed to access dashboard, stats, health, metrics and security APIs | loopback only |
| `security_event_retention` | Event age limit, maximum 30 days | `24h` |
| `security_event_max` | Maximum retained events, 1–100000 | `2000` |
| `security_window` | Threshold counting window, maximum one hour | `1m` |
| `alert_cooldown` | Minimum time between repeated alerts, maximum 24 hours | `5m` |
| `classical_alert_threshold` | Classical TLS connections before an alert | `1` |
| `tls_failure_alert_threshold` | TLS handshake failures per source before an alert | `5` |
| `backend_failure_alert_threshold` | Backend failures before an availability alert | `3` |
| `failed_request_threshold` | 401/403/404 responses per source before an event/alert | `5` |
| `request_rate_threshold` | Requests per source during `security_window` before an alert | `120` |

`Config.validate` rejects: an unknown policy, a relative or hostless backend URL, a scheme other than http or https, embedded credentials, a URL fragment, `http://` without the opt-in flag, only one of cert or key, unsafe probe paths/methods, invalid timeouts, invalid CIDRs and out-of-range monitoring bounds. `backend_max_conns_per_host` must be 1–100000; `backend_max_idle_conns_per_host` must be at least 1 and no greater than the active connection limit. Config files are decoded strictly: an unknown field (for example `polcy`) and any data after the JSON object are startup errors, and the error names the bad field. Environment variables prefixed with `PQSHIELD_` override corresponding JSON fields. The README contains the complete configuration and environment-variable reference, including `PQSHIELD_BACKEND_MAX_CONNS_PER_HOST`, `PQSHIELD_BACKEND_MAX_IDLE_CONNS_PER_HOST` and `PQSHIELD_PRESERVE_HOST`.

## 6. Security invariants (do not change without explicit approval)

Each of these is deliberate and, where noted, covered by a test. If a task requires touching one, say so plainly, then update the code, the test and the docs together.

**TLS**
1. The listener enforces TLS 1.3 minimum.
2. `require_pq` allows only `X25519MLKEM768`. `allow_classical` prefers `X25519MLKEM768`, then `X25519`, then `CurveP256`. Tested.
3. Never use `InsecureSkipVerify` in non-test code. HTTPS backend certificates and hostnames are always verified. It appears only on the test client in `main_test.go`. `preserve_host` changes only the outbound `Host` header; backend TLS verification still uses the backend URL.
4. Plain-HTTP backends stay opt-in through `allow_insecure_backend`. Only the example config enables it.

**Headers and data exposure**
5. `X-PQ-Shield-Group` and `X-PQ-Shield-PQ` are set (overwritten) on the outbound request, never trusted from the client. Responses get `X-PQ-Shield` and `X-Content-Type-Options: nosniff`.
6. Stats expose only the backend scheme and host, never its path or query. Tested with a secret in the URL.
7. Backend failures return a generic `502 backend unavailable`. Details go to the log only. `context.Canceled` is not counted as a backend failure. HTTP server panic and internal-error logs keep the message and stack or error text, capped at 1024 bytes; never add request URLs, query strings, headers or bodies, and the HTTP server supplies none. Tested.

**Endpoints**
8. Dashboard, stats, liveness and readiness endpoints accept GET and HEAD only (405 with `Allow: GET, HEAD` otherwise). Tested.
9. Dashboard and stats requests do not count as proxied traffic. Tested.
10. The dashboard response carries a restrictive `Content-Security-Policy` (`default-src 'none'`, `connect-src 'self'`, `frame-ancestors 'none'`; inline script and style are allowed because the dashboard is one embedded file), plus `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. Do not loosen it. Tested for presence.
11. The dashboard route uses the exact-match pattern `/__pqshield/{$}`. Do not "simplify" it, or it will swallow every path under `/__pqshield/`.
12. The stats JSON field names (`started`, `total_requests`, `pq_protected`, `classical_only`, `by_key_exchange_group`, `policy`, `tls_version`, `backend`, `backend_status`, `backend_checked_at`) are a public contract with the dashboard. Rename one only if you update `dashboard.html` and the tests in the same change. `backend_status` is `awaiting_request`, `connected` or `unavailable`.
    `TestDashboardServedAndDoesNotCountAsTraffic` also requires the served page to contain the text `Security overview` (it is in the `<title>`), so keep it. The dashboard may use only inline CSS and JS and same-origin `fetch`: the CSP blocks external fonts, images (including `data:` URLs), scripts and requests. Show only real counters, never estimated or placeholder numbers.
13. All operational endpoints use `operational_allowed_cidrs`, defaulting to loopback. Check the TCP peer address; never trust forwarded IP headers for authorization. This does not provide user authentication.
14. Security events must not store request URLs, query strings or bodies. Keep event count, metadata size, detector state and adoption samples bounded. Event source IPs require restricted API access. When the event store is full, evict the oldest event of the lowest severity first so low-severity noise cannot erase high-severity evidence. Record at most one `classical_connection` event per source IP per security window; connection counters still count every connection. Keep API order newest-first.
15. The crypto inventory distinguishes observed negotiated TLS version/key-exchange group from the signature algorithm encoded in the configured certificate. Do not claim the latter is the per-connection CertificateVerify scheme or post-quantum authentication.

**Concurrency and counting**
16. All stats, event store and inventory access goes through their mutexes. Snapshot methods return copies of maps/slices. Never return a struct that contains a mutex.
17. Existing dashboard counters count HTTP requests; crypto inventory counts completed TLS connections. Do not conflate them. Record each TLS connection once through `http.Server.ConnState` after its handshake completes, never from `tls.Config.VerifyConnection`, because a TLS 1.3 client can still reject the certificate after the server callback runs.

**Hardening**
18. Keep `ReadHeaderTimeout`, `IdleTimeout`, `MaxHeaderBytes`, and backend transport timeouts (dial, TLS handshake, response header).
19. `/__pqshield/healthz` is process liveness; `/__pqshield/readyz` actively probes the configured backend path and returns generic status only. The configured path/method must be safe for repeated requests. `/healthz` and `/readyz` are application paths and must be forwarded to the backend unchanged.
20. Only `/__pqshield` and `/__pqshield/...` are dispatched to the `ServeMux`. Every other path goes straight to the reverse proxy unchanged, including its escaped form, so `ServeMux` canonicalisation cannot rewrite application paths or be used to reach an operational handler. Observe the raw escaped path for suspicious-pattern detection before dispatching. Tested.
21. When `admin_listen` is set, operational routes are available only on that TLS 1.3 listener. It uses the configured listener certificate, keeps the TCP-peer CIDR check, and does not record admin TLS connections in the public connection inventory. With an empty value, operational routes stay on the public listener as before.
22. Per-IP request and concurrent TCP connection limits are disabled by default. Their tracking tables are bounded; requests or connections receive 429 when a limit is exceeded or new state cannot be stored. Do not key these controls from forwarded IP headers.
23. `/__pqshield/metrics` uses Prometheus text format, allows GET and HEAD only, and uses the same TCP-peer CIDR check as other operational routes. It must not expose source IPs or URLs in labels.

## 7. Code and test rules

- Run `gofmt`. Keep functions small and named for what they do. Comment the *why* on security-relevant lines.
- Every behaviour change needs a test in `main_test.go` or `security_test.go`. Reuse `startShield(t, policy)` and `testClient(curves...)` for TLS integration.
- Tests must be deterministic and run offline.
- Do not log secrets, private keys, request bodies, or backend URLs that could contain credentials.
- Update `README.md`, `SECURITY.md`, `config.example.json` and the tables in this file in the same change as the code.
- Do not add a dependency unless the owner approves it and you state the reason (for example `golang.org/x/crypto/acme/autocert` for Let's Encrypt).

**Definition of done** for any task:
1. `go test ./...`, `go test -race ./...`, `go vet ./...` and `gofmt -l .` are all clean.
2. New or changed behaviour has a test.
3. Docs match the code.
4. `git status` shows no binaries, keys, certificates or scratch configs.
5. You gave the owner the plain-language summary from section 2.

## 8. Files that must never be committed

The `.gitignore` covers these, but check `git status` anyway before every commit:
- built binaries (`pq-shield`, `pq-shield-proxy`)
- private keys and certificates (`*.key`, `*.pem`, `*.crt` and similar)
- `.env` files
- scratch or local configs (`strict.json`, `config.local.json`, `config.json`). Only `config.example.json` belongs in the repo.

If a secret was ever committed, tell the owner immediately. Deleting it in a later commit does not remove it from history, and the key or certificate must be treated as compromised and replaced.

## 9. Roadmap

Status as of the last review of the repo. Check the code before assuming something is still missing.

**Done:** hybrid ML-KEM TLS listener, two policy modes, reverse proxy, JSON request stats and dashboard, backend readiness/liveness checks, bounded security events, TLS connection inventory, local threshold/cooldown alerts, CIDR-protected monitoring APIs, Docker templates and automated tests.

**To do, in the owner's order of interest:**

1. **Real browser test.** Chrome and Firefox both offer ML-KEM hybrid. Confirm `X25519MLKEM768` shows in the stats and take a screenshot for the README.

2. **Docker.**
   - The local image, `.dockerignore` and Compose demo exist. Build and validate the image when a Docker daemon is available.
   - Multi-platform publishing to GHCR (https://ghcr.io) or Docker Hub (https://hub.docker.com) remains a release task.

3. **Let's Encrypt.** Automatic certificates through `golang.org/x/crypto/acme/autocert` (https://pkg.go.dev/golang.org/x/crypto/acme/autocert) or certmagic (https://github.com/caddyserver/certmagic). Needs a domain and a VPS with ports 80 and 443 to test.

4. **Request and connection analytics.** The security monitor records handshake failures separately from proxied HTTP request counters. Keep those measures distinct if adding new dashboard totals.

5. **Repo polish.** The MIT `LICENSE` and the GitHub Actions workflows (format, test, race, vet, build, vulnerability/security scanning) exist. Remaining: add a repository description and topics on GitHub.

6. **Stronger operator authentication.** Operational routes have a TCP-peer CIDR allowlist, defaulting to loopback, and can run on a separate TLS admin listener. These controls provide network filtering, not user authentication; an authenticated session or token remains a future architecture change.

**Known limitations to keep documenting honestly:** certificates are classical, counters live in memory and reset on restart, the dashboard is an operational metric and not an audit log, and the optional in-process per-IP limits are disabled by default and do not provide distributed rate limiting.

## 10. Git etiquette

- Small, focused commits with clear messages, for example `Add rejected-handshake counter`.
- Run the checks in section 7 before committing.
- Do not push, force-push, rewrite history or delete branches without the owner's explicit go-ahead. Pushing uses the GitHub CLI (`gh`) already set up on their machine.
- Security questions and vulnerability reports follow `SECURITY.md`. Never paste real keys or customer data into issues, commits or chat.
