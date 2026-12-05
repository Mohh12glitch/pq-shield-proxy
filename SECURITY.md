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

Hybrid key exchange does not itself provide post-quantum authentication.
Certificate signature algorithms are a separate security property.

## Deployment checklist

- Use a valid public certificate and private key.
- Use HTTPS for the backend unless it is on a trusted local network.
- Restrict access to `/__pqshield/` and `/__pqshield/stats`.
- These operational endpoints have no built-in authentication; enforce network
  access controls if the listener is reachable by untrusted clients.
- Request bodies and full request duration are not capped, so deployments
  exposed to untrusted clients should enforce appropriate upload, rate, and
  connection limits at a trusted edge.
- Use `require_pq` only when all intended clients support the hybrid group.
- Keep Go and the host operating system patched.
- Treat the built-in dashboard counters as operational metrics, not an audit log.
