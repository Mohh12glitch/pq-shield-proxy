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
- `/healthz` is a process liveness check. `/readyz` actively sends the configured
  GET or HEAD request to the backend, with a bounded timeout, and returns only
  generic readiness status. The readiness route is not a passive check.
- Operational routes, including the dashboard, stats, health, readiness and
  security APIs, compare the TCP peer IP against `operational_allowed_cidrs`.
  The default permits loopback only. This is network filtering, not user
  authentication; forwarded headers are deliberately ignored for this check.
- Security events are retained in a concurrency-safe bounded in-memory store.
  Event metadata excludes request URLs, query strings and bodies. Source IPs
  are included where observed, so keep the security API restricted.
- TLS inventory counts completed public TLS connections and reports negotiated
  protocol/group separately from the configured certificate's encoded
  signature algorithm. It does not claim to observe per-connection
  CertificateVerify signatures.
- Classical connections, backend errors, TLS failures, unusual methods and
  suspicious path markers are recorded as observations. An uncommon method is
  informational; pattern matching does not claim that an attacker is present.
- Alert events are emitted locally after configured thresholds and cooldowns.
  There is no external notification or persistent event store.
- Structured logs include request method, remote address, negotiated group and
  PQ flag, but do not include request paths, query strings, bodies or backend
  URLs with paths and queries.

Hybrid key exchange does not itself provide post-quantum authentication.
Certificate signature algorithms are a separate security property.

## Deployment checklist

- Use a valid public certificate and private key.
- Use HTTPS for the backend unless it is on a trusted local network.
- Configure `operational_allowed_cidrs` for the administrative and monitoring
  peer addresses, and add firewall controls where a load balancer is involved.
- Restrict `/healthz` and `/readyz` too when probe status should be private.
- Configure `health_check_path` to a safe endpoint. A readiness call creates a
  backend request, and the default `HEAD /` may not be supported by every app.
- These operational endpoints have no built-in authentication; enforce network
  access controls if the listener is reachable by untrusted clients.
- Request bodies and full request duration are not capped, so deployments
  exposed to untrusted clients should enforce appropriate upload, rate, and
  connection limits at a trusted edge.
- Use `require_pq` only when all intended clients support the hybrid group.
- Keep Go and the host operating system patched.
- Treat the built-in dashboard counters as operational metrics, not an audit log.
