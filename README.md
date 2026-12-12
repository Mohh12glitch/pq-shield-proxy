# PQ Shield Proxy

PQ Shield is a lightweight Go reverse proxy for legacy web applications. It
terminates client TLS 1.3 and prefers hybrid `X25519MLKEM768` key exchange when
the client and Go runtime support it, then forwards HTTP requests to an
unchanged backend.

## Security model

There are two separate connections:

- Client to PQ Shield: TLS 1.3. `policy` controls whether classical key
  exchange fallback is allowed.
- PQ Shield to backend: HTTP or HTTPS as selected by `backend`. HTTPS
  certificate and hostname verification are enabled. An optional private CA
  bundle can be configured with `backend_ca_file`.

Hybrid key exchange does not make the server certificate or its signature
post-quantum. Certificates and signatures remain classical. HTTP backends are
disabled unless explicitly opted into, for example for a trusted local network.

## Quick start

“Harvest now, decrypt later” describes an attacker recording encrypted traffic
today in hopes of decrypting it with a future quantum computer. PQ Shield
prefers hybrid X25519 and ML-KEM key exchange to protect the client-to-proxy
session against that risk when the client supports it. Certificates and
signatures remain classical.

```text
Browser -- TLS 1.3, hybrid key exchange --> PQ Shield -- HTTP or HTTPS --> Legacy backend
```

Run these three commands in separate terminals as needed:

```sh
python3 -m http.server 5000
```

```sh
go run . -config config.development.example.json
```

```sh
curl -k --curves X25519MLKEM768 https://localhost:8443/
```

## Requirements

- Go 1.27.5 or newer for local builds (`go.mod` pins the toolchain; CI and Docker use `GOTOOLCHAIN=local`).
- A TLS certificate and private key for a production listener.
- Docker Compose for the included local deployment example (optional).

## Local development

Start a local backend in one terminal:

```sh
python3 -m http.server 5000
```

In another terminal, run the proxy using the development configuration (it
explicitly opts into HTTP to loopback):

```sh
go run . -config config.development.example.json
```

The proxy listens at `https://localhost:8443`. The development listener uses a
temporary self-signed certificate, so `curl` needs `-k`:

```sh
curl -k --curves X25519MLKEM768 https://localhost:8443/
curl -k https://localhost:8443/__pqshield/
curl -k https://localhost:8443/__pqshield/stats
```

`allow_classical` prefers hybrid key exchange but permits compatible classical
fallback. Set `policy` to `require_pq` to reject a TLS client that cannot
negotiate the hybrid group.

## Build and run

```sh
go test ./...
go build -o pq-shield .
./pq-shield -config config.production.example.json
```

`-config` is optional. Without it, environment variables and built-in defaults
are used. Environment variables override JSON values. The config file is decoded
strictly: an unknown field name stops startup with an error that names the field
(`{"polcy":"require_pq"}` is rejected instead of quietly running as
`allow_classical`), and data after the JSON object is rejected too. Supported
environment variable names are:

| Variable | Config field |
|---|---|
| `PQSHIELD_LISTEN` | `listen` |
| `PQSHIELD_ADMIN_LISTEN` | `admin_listen` |
| `PQSHIELD_BACKEND` | `backend` |
| `PQSHIELD_CERT_FILE` | `cert_file` |
| `PQSHIELD_KEY_FILE` | `key_file` |
| `PQSHIELD_POLICY` | `policy` |
| `PQSHIELD_ALLOW_INSECURE_BACKEND` | `allow_insecure_backend` |
| `PQSHIELD_PRESERVE_HOST` | `preserve_host` |
| `PQSHIELD_BACKEND_CA_FILE` | `backend_ca_file` |
| `PQSHIELD_HEALTH_CHECK_PATH` | `health_check_path` |
| `PQSHIELD_HEALTH_CHECK_METHOD` | `health_check_method` |
| `PQSHIELD_HEALTH_CHECK_TIMEOUT` | `health_check_timeout` |
| `PQSHIELD_BACKEND_RESPONSE_HEADER_TIMEOUT` | `backend_response_header_timeout` |
| `PQSHIELD_BACKEND_MAX_CONNS_PER_HOST` | `backend_max_conns_per_host` |
| `PQSHIELD_BACKEND_MAX_IDLE_CONNS_PER_HOST` | `backend_max_idle_conns_per_host` |
| `PQSHIELD_RATE_LIMIT_REQUESTS` | `rate_limit_requests` |
| `PQSHIELD_RATE_LIMIT_WINDOW` | `rate_limit_window` |
| `PQSHIELD_MAX_CONCURRENT_CONNECTIONS_PER_IP` | `max_concurrent_connections_per_ip` |
| `PQSHIELD_OPERATIONAL_ALLOWED_CIDRS` | `operational_allowed_cidrs` (comma-separated CIDRs) |
| `PQSHIELD_SECURITY_EVENT_RETENTION` | `security_event_retention` |
| `PQSHIELD_SECURITY_EVENT_MAX` | `security_event_max` |
| `PQSHIELD_SECURITY_WINDOW` | `security_window` |
| `PQSHIELD_ALERT_COOLDOWN` | `alert_cooldown` |
| `PQSHIELD_CLASSICAL_ALERT_THRESHOLD` | `classical_alert_threshold` |
| `PQSHIELD_TLS_FAILURE_ALERT_THRESHOLD` | `tls_failure_alert_threshold` |
| `PQSHIELD_BACKEND_FAILURE_ALERT_THRESHOLD` | `backend_failure_alert_threshold` |
| `PQSHIELD_FAILED_REQUEST_THRESHOLD` | `failed_request_threshold` |
| `PQSHIELD_REQUEST_RATE_THRESHOLD` | `request_rate_threshold` |

Boolean values use `true` or `false`. The readiness probe accepts only GET or
HEAD and an absolute path without a query string or fragment. Its default is
`HEAD /` with a 3 second timeout. Choose a probe endpoint that is safe for the
selected method. Every readiness check sends a real request to the backend.
Upstream connections are capped at 256 per host by default, with up to 32 idle
connections retained per host. Configure `backend_max_conns_per_host` and
`backend_max_idle_conns_per_host` to match the backend's capacity; idle
connections may not exceed the active connection cap.

Optional inbound limits are disabled by default. Set `rate_limit_requests` to
allow that many requests per source IP during each `rate_limit_window` (default
`1m`), and set `max_concurrent_connections_per_ip` to cap simultaneous public
TCP connections from one source IP. Exceeding either limit returns HTTP 429.
The limits use the TCP peer address, not forwarded headers. Their state is
bounded to 65,536 source entries and 65,536 tracked connections; new sources
are refused with 429 while the table is full and no expired rate state can be
pruned.

## TLS certificates and backend setup

Set `cert_file` and `key_file` together for the public listener. PQ Shield
checks the certificate validity period and server-auth usage at startup. Keep
the private key readable only by the service account. If either field is
omitted, the proxy creates a temporary self-signed development certificate;
that is unsuitable for a public production service.

For a backend with a publicly trusted certificate, use its `https://` URL. For
a private CA, put the CA certificate in a PEM file and set `backend_ca_file`.
The configured CA supplements the system trust pool. The proxy still verifies
the hostname and certificate chain. Never use `allow_insecure_backend` to
ignore HTTPS certificate errors; that option only permits a plain HTTP URL.

## Separate admin listener

By default, operational routes remain on the public listener. Set
`admin_listen` (or `PQSHIELD_ADMIN_LISTEN`) to an address such as
`127.0.0.1:9444` to serve the dashboard, stats, health checks and security APIs
only on a second listener. The admin listener requires TLS 1.3 and reuses the
same certificate and key as the public listener. The
`operational_allowed_cidrs` TCP peer check applies on both listeners. Admin
connections are not included in the public TLS connection inventory. Leave
`admin_listen` empty to keep the existing single-listener behavior.

When a separate admin listener is enabled, the public listener returns 404 for
reserved `/__pqshield` routes. Open the dashboard and API on the admin address,
for example `https://127.0.0.1:9444/__pqshield/`.

The production example uses `require_pq`, HTTPS to the backend and mounted
listener certificate paths. Replace the example backend name and provide the
certificate files using your deployment's secret mechanism before starting.

## Upstream Host header

By default the proxy sends the backend URL's address as the `Host` header, so
existing deployments are unchanged. Legacy applications that rely on virtual
hosts, absolute redirects, cookies or CSRF origin checks can need the client's
original host instead. Set `preserve_host` to `true` (or
`PQSHIELD_PRESERVE_HOST=true`) to forward the client's `Host` unchanged. The
default is `false`.

Preserving the host changes only the request header. HTTPS backend certificate
and hostname verification still uses the backend URL, so this option cannot be
used to bypass certificate checks.

## Scanning any HTTPS server

`pq-shield scan` inspects a remote HTTPS endpoint without changing it. The
port defaults to 443 when omitted. It runs three separate handshakes: one with
the default client preferences, one restricted to the hybrid `X25519MLKEM768`
group, and one restricted to classical groups (`X25519`, `P-256`). The report
shows the negotiated TLS version and key-exchange group, whether that group is
hybrid ML-KEM, the certificate signature algorithm and expiry, and whether the
server accepts hybrid and classical-only key exchange.

Certificate and hostname verification stays enabled. An untrusted, expired or
mismatched certificate is reported as a finding and makes the command exit with
status 1; verification is never turned off. `--timeout` sets the per-probe
timeout (default `10s`), and `--json` prints the report as JSON:

```sh
go run . scan example.com:443
go run . scan --json example.com
go run . scan --timeout 5s example.com:443
```

Hybrid key exchange does not make the remote certificate or signature
post-quantum.

## Docker deployment

The local Compose example starts an Nginx backend and the proxy:

```sh
docker compose up --build
```

Then open `https://localhost:8443` (the development certificate requires
trust-on-first-use or `curl -k`). The dashboard is at
`https://localhost:8443/__pqshield/`.

The Compose file is a development example: it permits HTTP only on the private
Compose network, uses a self-signed listener certificate, and does not provide
production access controls. For a deployment, build the included `Dockerfile`,
mount a production JSON config at `/etc/pqshield/config.json`, mount listener
certificate/key and any backend CA read-only, then set `backend` to a hostname
reachable from the container. Inside a container, `127.0.0.1` refers to that
container itself. Add network policy, TLS certificate rotation, secrets
management, and access restrictions for the dashboard and operational routes
at the deployment layer.

The image uses a minimal scratch runtime and runs as UID 65532. It includes
system CA certificates for verified HTTPS upstreams.

## Dashboard and operational endpoints

- `/__pqshield/` — dashboard, refreshed every two seconds.
- `/__pqshield/stats` — live JSON statistics.
- `/__pqshield/healthz` — liveness check; returns 204 while the proxy process is
  serving.
- `/__pqshield/readyz` — active readiness check; sends the configured GET or
  HEAD request to the backend and returns 204 for a 2xx backend response,
  otherwise 503.
- `/__pqshield/metrics` — Prometheus text metrics for request, TLS, backend and
  retained-event counters. It uses the operational CIDR check and emits no
  source IP or URL labels.
- `/__pqshield/security/summary` — threat counters and event category/severity
  totals.

### Screenshots

Dashboard screenshot: pending maintainer capture; save as
`docs/screenshots/dashboard.png` and add it here.

Browser hybrid-key-exchange test screenshot: pending maintainer capture; save
as `docs/screenshots/browser-hybrid-kex.png` and add it here.
- `/__pqshield/security/event-stats` — event totals and monitoring counters.
- `/__pqshield/security/events?limit=50&offset=0` — recent events, newest first
  (`limit` 1–200; `offset` 0–1,000,000).
- `/__pqshield/security/inventory` — observed TLS versions, key-exchange groups,
  connection totals and process-local PQ adoption samples.

All dashboard, stats, health, readiness and security API routes use the
`operational_allowed_cidrs` source-address allowlist. It defaults to loopback
only; configure the operator or monitoring network explicitly for remote use.
The check uses the TCP peer address, not client-supplied forwarding headers. A
load balancer therefore needs to be included in the allowlist and separately
protect access to the proxy. These routes have no user authentication.

Only `/__pqshield` and paths under `/__pqshield/` are handled by the proxy
itself. Every other path is forwarded to the backend exactly as sent, including
double slashes, dot segments and percent-encoded characters; the proxy does not
redirect or clean those paths. The allowlist is enforced inside the operational
handlers, so a path that merely looks like an operational route after
normalisation cannot bypass it.

Health and readiness responses do not expose backend URLs or error details.
Probe traffic does not increment proxied request counts, but readiness updates
backend status and threat monitoring.

**Breaking change:** the proxy's own probe endpoints moved from `/healthz` and
`/readyz` to `/__pqshield/healthz` and `/__pqshield/readyz`. `/healthz` and
`/readyz` are now ordinary application paths forwarded to the backend, so a
legacy app can serve its own health endpoints. Update load balancer, container
and uptime checks to the new paths.

Threat monitoring records completed TLS connection versions/groups, failed
handshakes, classical-only connections, backend transport failures/timeouts,
repeated authorization/not-found responses, unusual methods, clearly suspicious
path encodings/traversal markers and per-source request-rate threshold events.
Ordinary methods are accepted; uncommon methods are informational observations.
Patterns are recorded by rule ID, not by saving the request URL, query or body.
Threshold events are rate-limited by `alert_cooldown`; no external notification
service is contacted.

HTTP server panics and internal errors are logged with their message and stack
or error text, capped at 1024 bytes, so crashes can be debugged. TLS handshake
failures log the reported error text as well. Request URLs, query strings,
headers and bodies are not added to these logs.

`security_event_max` bounds retained records and `security_event_retention`
expires old entries. When the store is full, the oldest event of the lowest
severity is evicted first, so a flood of low-severity records cannot erase
alerts. Classical-key-exchange events are stored at most once per source IP per
`security_window`; the connection counters still count every connection.
Default alert thresholds are one classical connection,
five failed TLS handshakes, three backend failures, five repeated 401/403/404
responses, and 120 requests per source per `security_window`.

The dashboard reports HTTP request counts grouped by the key-exchange group
negotiated on each client connection. It does not count unique users or TLS
handshakes. Counters are in memory and reset at restart; they are operational
metrics, not an audit log.

The separate cryptographic inventory counts completed TLS connections. A
connection is recorded once, only after its TLS handshake has completed and the
server has read a request on it, so HTTP/1.1 keep-alive and HTTP/2 requests on
one connection count once. A client that rejects the certificate never becomes
an observed connection; it is recorded as a failed handshake instead. The
listener offers HTTP/2 and HTTP/1.1 over TLS 1.3. It reports the certificate
signature algorithm encoded in the configured listener certificate separately
from observed negotiated TLS versions and key-exchange groups. It does not
observe each connection's CertificateVerify signature scheme. PQ adoption
samples are process-local, minute-bucketed snapshots from real completed
connections and reset at restart.

## Testing and validation

```sh
go test ./...
go test -race ./...
go vet ./...
gofmt -l .
git diff --check
go build -o pq-shield .
docker build -t pq-shield-proxy:local .
```

The tests cover hybrid negotiation and classical policy behavior, HTTP and
verified HTTPS backends, proxy header handling, readiness/liveness, backend
failure and timeout, larger bodies, concurrent requests, dashboard statistics,
configuration, graceful shutdown, event retention and concurrency, TLS
inventory, conservative threat observations, alert thresholds/cooldowns,
operational CIDR access control, API pagination and dashboard monitoring.

The GitHub Actions workflows in `.github/workflows/` run formatting, unit and
integration tests, the race detector, `go vet`, a binary build, `govulncheck`,
`gosec` and a secret scan on every push and pull request.

## Known limitations

- TLS authentication still uses classical certificates and signatures.
- Statistics are in-memory and reset when the process restarts.
- Dashboard and health routes have no built-in user authentication. Optional
  per-IP request and concurrent-connection limits are disabled by default.
- The operational CIDR allowlist is network access control, not user
  authentication. Configure it for the peer address visible to the proxy; do
  not trust forwarded IP headers for this decision.
- TLS handshake failure records use Go HTTP server handshake errors, with
  explicit detection for `require_pq` classical-only rejections. Raw TLS errors
  are not stored in events.
- Events, cooldown state, counters and adoption history are in memory and reset
  when the process restarts. Alerts are local events only.
- An active readiness probe can trigger application behavior on its configured
  path; use a safe endpoint and method.
- The proxy does not automatically provision or renew public certificates.
- A successful backend readiness response checks only the configured request;
  it does not guarantee every application route is healthy.

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 Mohit Kumar Yadav.
