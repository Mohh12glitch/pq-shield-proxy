# PQ Shield Proxy — Developer Guide

Architecture, configuration, security, and operations  
Project documentation · 5 December 2026

## Project snapshot

| Area | Current implementation |
|---|---|
| Language/toolchain | Go 1.27.5 or newer |
| Public listener | TLS 1.3 minimum |
| Key exchange | Prefers X25519MLKEM768 when supported |
| Backend connection | HTTP or HTTPS; HTTPS certificate verification stays enabled |
| Dashboard | /__pqshield/ with JSON stats at /__pqshield/stats |

## 1. Project overview

PQ Shield Proxy sits between clients and a legacy web server. It terminates client TLS, records the negotiated key-exchange group for each proxied HTTP request, and forwards requests to the configured backend. The backend does not need PQ Shield-specific code.

~~~text
Client ── TLS 1.3 / hybrid KEX ──> PQ Shield ── HTTP or HTTPS ──> Backend
~~~

The two network legs have separate security properties. The public listener always requires TLS 1.3. The backend leg follows its configured URL: HTTPS encrypts the upstream connection and verifies its certificate; HTTP is plaintext and requires an explicit opt-in.

### Repository map

| File | Purpose |
|---|---|
| [main.go](../main.go) | Configuration, TLS setup, reverse proxy, counters, dashboard and stats handlers. |
| [dashboard.html](../dashboard.html) | Embedded single-page dashboard; CSS and JavaScript are included. |
| [main_test.go](../main_test.go) | TLS policy, configuration, dashboard and stats tests. |
| [config.example.json](../config.example.json) | Loopback development example with explicit HTTP opt-in. |
| [README.md](../README.md) | Quick start and configuration summary. |
| [SECURITY.md](../SECURITY.md) | Security boundaries and deployment checklist. |
| [go.mod](../go.mod) | Module name and minimum Go version. |

## 2. Build and run

Requirements: Go 1.27.5 or newer. Run these commands from the project root:

~~~sh
go test ./...
go build -o pq-shield .
./pq-shield -config config.example.json
~~~

The example backend is http://127.0.0.1:5000 and opts into plaintext HTTP for local development. When cert_file and key_file are empty, the proxy generates a self-signed development certificate. Use a trusted certificate in production.

### Configuration reference

| JSON field | Default / values | Notes |
|---|---|---|
| listen | :8443 | Address for the public TLS listener. |
| backend | https://127.0.0.1:5000 | Absolute HTTP or HTTPS URL with a host. Embedded credentials and fragments are rejected. |
| cert_file | Empty in development | Public listener certificate path. Set together with key_file. |
| key_file | Empty in development | Matching private key path. Set together with cert_file. |
| policy | allow_classical | allow_classical prefers hybrid and permits fallback; require_pq offers only X25519MLKEM768. |
| allow_insecure_backend | false | Must be true to permit a plaintext HTTP backend. |

## 3. Request and TLS behavior

- The public TLS config has a TLS 1.3 minimum and prefers X25519MLKEM768 when policy allows fallback.
- require_pq configures only X25519MLKEM768; classical-only clients fail the TLS handshake.
- allow_classical offers X25519MLKEM768, then X25519 and P-256.
- Hybrid key exchange is separate from certificate authentication and signature algorithms.
- The upstream HTTPS transport retains normal certificate and hostname verification. Do not set InsecureSkipVerify.
- Configured listener certificates must match their private key and be currently valid. Constrained key usage must permit digital signatures and server authentication.
- Upstream dial, TLS handshake, and response-header waits use bounded timeouts.
- SIGINT and SIGTERM start a graceful server shutdown with a 15-second deadline.

### Forwarded headers

| Header | Direction | Meaning |
|---|---|---|
| X-PQ-Shield-Group | Proxy to backend | Negotiated key-exchange group. Client-provided values are replaced. |
| X-PQ-Shield-PQ | Proxy to backend | Whether the negotiated group name includes MLKEM. |
| X-PQ-Shield | Response to client | Echoes the group recorded for the proxied request. |
| X-Forwarded-For / Host / Proto | Proxy to backend | Client-supplied forwarding headers are removed; the proxy generates these values. Other forwarded fields from the client are discarded. |

Counters count HTTP requests, not unique visitors or TLS handshakes. Dashboard and stats routes are served directly and are excluded from backend traffic counts.

## 4. Dashboard and stats API

The embedded dashboard at https://<host>:8443/__pqshield/ polls https://<host>:8443/__pqshield/stats every two seconds. Both operational endpoints accept GET and HEAD; other methods receive 405. Responses include no-store headers. The dashboard uses inline CSS and JavaScript under a restrictive Content Security Policy.

| JSON property | Description |
|---|---|
| started | UTC process start timestamp; used to calculate uptime. |
| total_requests | Number of proxied HTTP requests observed. |
| pq_protected / classical_only | Requests classified as hybrid PQ or classical-only. |
| by_key_exchange_group | Map of negotiated group names to request counts. |
| policy / tls_version | Configured policy and public TLS minimum. |
| backend | Backend scheme and authority only. Path and query are omitted. |
| backend_status | awaiting_request, connected, or unavailable, based on the latest upstream outcome. |
| backend_checked_at | UTC time of the latest upstream outcome; omitted before one exists. |

Backend status is based on proxied requests, not an active health check. Any received HTTP response counts as connected, including 4xx or 5xx. Transport errors mark it unavailable; client cancellation does not.

## 5. Security and deployment

- Use HTTPS upstream except on a trusted local network. Plain HTTP is disabled unless explicitly enabled.
- Use a trusted production certificate and private key for the public listener.
- Restrict network access to /__pqshield/ and /__pqshield/stats; they expose operational metrics and policy.
- The dashboard exposes only backend scheme and host. Backend URLs containing embedded credentials are rejected.
- The dashboard and stats endpoints have no built-in authentication; restrict them with network access controls.
- Use require_pq only when intended clients support X25519MLKEM768.
- Counters are in-memory operational metrics, not an audit log, and reset at process restart.

See [SECURITY.md](../SECURITY.md) for the maintained security checklist and [README.md](../README.md) for run instructions.

## 6. Development workflow

- Keep changes incremental and preserve the security model of both network legs.
- Update tests when changing config validation, TLS policy, proxy headers, stats, or dashboard behavior.
- Run gofmt on changed Go files, then run go test ./... and git diff --check.
- Do not commit or push local changes unless explicitly requested.

### Main code entry points

| Function / type | Role |
|---|---|
| Config.applyDefaults / Config.validate | Apply defaults and reject malformed or unsafe configuration. |
| newTLSConfig | Build public TLS 1.3 settings and load or generate a certificate. |
| newHandler | Create operational endpoints and the reverse proxy. |
| Stats.record / Stats.snapshot | Record request counts and return a mutex-protected copy. |
| groupInfo | Read negotiated TLS CurveID from the incoming request. |
| selfSignedCert | Generate a short-lived localhost development certificate. |
