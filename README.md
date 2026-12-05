# PQ Shield Proxy

PQ Shield is a reverse proxy that terminates client TLS 1.3 and prefers the
hybrid `X25519MLKEM768` key-exchange group when supported by both sides.

## Important security boundary

There are two independent connections:

- Client → PQ Shield: TLS 1.3. The `policy` setting controls whether classical
  key-exchange fallback is permitted.
- PQ Shield → backend: determined by the `backend` URL. Use `https://` to
  encrypt this connection. HTTPS certificate verification remains enabled.

Hybrid key exchange is not the same as post-quantum certificate authentication.
The certificate and signature algorithms are separate parts of the TLS design.

## Requirements

- Go 1.25 or newer
- A certificate and private key for production use

## Run

```sh
go test ./...
go build -o pq-shield .
./pq-shield -config config.example.json
```

The included example is for local development and explicitly enables a plain
HTTP backend on loopback. Do not copy that setting into a production deployment.

## Configuration

| Field | Meaning |
|---|---|
| `listen` | Address for the public TLS listener; default `:8443` |
| `backend` | Absolute `http://` or `https://` backend URL |
| `cert_file` | Public listener certificate |
| `key_file` | Public listener private key |
| `policy` | `allow_classical` or `require_pq` |
| `allow_insecure_backend` | Must be `true` to permit plain HTTP upstreams |

Plain HTTP upstreams are rejected unless `allow_insecure_backend` is explicitly
set to `true`. Use this only when the backend is on a trusted local network.
For HTTPS upstreams, normal certificate and hostname verification is enforced;
there is no insecure verification bypass.

For production, configure a trusted certificate for the public listener and
use an HTTPS backend. The stats and dashboard endpoints are operational
endpoints on the same listener; restrict access to them with network controls
or place the proxy behind an appropriate access-control layer.

## Endpoints

- `https://<host>:8443/__pqshield/` — dashboard
- `https://<host>:8443/__pqshield/stats` — JSON counters

The proxy adds `X-PQ-Shield` to backend responses and sends
`X-PQ-Shield-Group` and `X-PQ-Shield-PQ` to the backend.

The counters count HTTP requests, not unique visitors or TLS handshakes.
