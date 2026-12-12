# Security model

PQ Shield terminates client TLS and may negotiate the hybrid
`X25519MLKEM768` key-exchange group, depending on client support and the Go TLS
implementation.

## Separate connections

- Client to PQ Shield: TLS 1.3, governed by `policy`.
- PQ Shield to backend: governed by `backend`.
- An `http://` backend is plaintext and is disabled unless
  `allow_insecure_backend` is explicitly set to `true`.
- An `https://` backend uses normal certificate and hostname verification.
  Certificate verification must not be disabled.
- The proxy removes client-supplied `Forwarded`, `X-Real-IP`, and `X-Forwarded-*`
  fields before generating its own `X-Forwarded-For`, `X-Forwarded-Host`, and
  `X-Forwarded-Proto` values.
- Backend and request URL paths are omitted from access and transport-error
  logs because paths and query strings can contain sensitive values.
- Configured listener certificates must have a matching private key, be within
  their validity period, permit digital signatures when KeyUsage is constrained,
  and permit server authentication when ExtendedKeyUsage is constrained.
- `backend_ca_file`, when configured, adds PEM trust roots to the system CA
  pool. HTTPS hostname and certificate verification remain enabled.
- The `scan` subcommand is an outbound diagnostic client. It verifies the remote
  certificate and hostname against the system trust store and reports a
  verification failure as a finding. It never disables certificate verification.
- `preserve_host` forwards the client's `Host` header to the backend and is off
  by default. It changes only the header; HTTPS certificate and hostname
  verification still uses the backend URL, so it cannot disable verification.
- `/__pqshield/healthz` is a process liveness check. `/__pqshield/readyz`
  actively sends the configured GET or HEAD request to the backend, with a
  bounded timeout, and returns only generic readiness status. The readiness
  route is not a passive check. `/healthz` and `/readyz` belong to the backend
  application and are proxied unchanged.
- Operational routes, including the dashboard, stats, health, readiness and
  security APIs, compare the TCP peer IP against `operational_allowed_cidrs`.
  The default permits loopback only. This is network filtering, not user
  authentication; forwarded headers are deliberately ignored for this check.
- If `admin_listen` is configured, those routes are served only on its separate
  TLS 1.3 listener, using the same certificate as the public listener. The
  CIDR check still applies, and admin TLS connections do not enter the public
  connection inventory. Without it, the existing public listener serves them.
- `/__pqshield/metrics` is subject to the same TCP-peer CIDR and method checks.
  Metric names have no labels containing source addresses, URLs, or other
  request-specific values.
- Only the reserved `/__pqshield` namespace is routed to the proxy's own
  handlers. Every other request path, including dot segments, double slashes and
  percent-encoded forms, is forwarded to the backend unchanged after
  suspicious-path observation. The proxy does not redirect or rewrite those
  paths, and the allowlist check is inside each operational handler.
- Security events are retained in a concurrency-safe bounded in-memory store.
  Event metadata excludes request URLs, query strings and bodies. Source IPs
  are included where observed, so keep the security API restricted. When the
  store is full, the oldest event of the lowest severity is evicted first.
  Classical connection events are recorded at most once per source IP per
  `security_window`; inventory counters still count every connection.
- TLS inventory counts completed public TLS connections and reports negotiated
  protocol/group separately from the configured certificate's encoded
  signature algorithm. It does not claim to observe per-connection
  CertificateVerify signatures. A connection is counted once, after the
  handshake completes and a request is read; a client that rejects the
  certificate is a failed handshake, not an observed connection.
- Classical connections, backend errors, TLS failures, unusual methods and
  suspicious path markers are recorded as observations. An uncommon method is
  informational; pattern matching does not claim that an attacker is present.
- Alert events are emitted locally after configured thresholds and cooldowns.
  There is no external notification or persistent event store.
- Structured logs include request method, remote address, negotiated group and
  PQ flag, but do not include request paths, query strings, bodies or backend
  URLs with paths and queries.
- HTTP server panics and internal errors are logged with their message and stack
  or error text, capped at 1024 bytes, so crashes remain diagnosable. TLS
  handshake failures also log the reported error text. The HTTP server does not
  supply request headers, bodies, URLs or query strings to this logger, and the
  proxy does not add them.

Hybrid key exchange does not itself provide post-quantum authentication.
Certificate signature algorithms are a separate security property.

## Deployment checklist

- Use a valid public certificate and private key.
- Use HTTPS for the backend unless it is on a trusted local network.
- Configure `operational_allowed_cidrs` for the administrative and monitoring
  peer addresses, and add firewall controls where a load balancer is involved.
- Restrict `/__pqshield/healthz` and `/__pqshield/readyz` too when probe status
  should be private.
- Configure `health_check_path` to a safe endpoint. A readiness call creates a
  backend request, and the default `HEAD /` may not be supported by every app.
- These operational endpoints have no built-in authentication; enforce network
  access controls if the listener is reachable by untrusted clients.
- Request bodies and full request duration are not capped, so deployments
  exposed to untrusted clients should enforce appropriate upload, rate, and
  connection limits at a trusted edge.
- Optional per-IP request and concurrent TCP connection limits can add an
  in-process cap. They are disabled by default, use the TCP peer address, and
  return HTTP 429 when exceeded. Their state is bounded; this is not a
  replacement for edge filtering or distributed rate limiting.
- Use `require_pq` only when all intended clients support the hybrid group.
- Keep Go and the host operating system patched.
- Treat the built-in dashboard counters as operational metrics, not an audit log.
