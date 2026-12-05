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

Hybrid key exchange does not itself provide post-quantum authentication.
Certificate signature algorithms are a separate security property.

## Deployment checklist

- Use a valid public certificate and private key.
- Use HTTPS for the backend unless it is on a trusted local network.
- Restrict access to `/__pqshield/` and `/__pqshield/stats`.
- Use `require_pq` only when all intended clients support the hybrid group.
- Keep Go and the host operating system patched.
- Treat the built-in dashboard counters as operational metrics, not an audit log.
