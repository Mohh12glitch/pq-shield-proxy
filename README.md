# PQ Shield Proxy

A reverse proxy that puts **post-quantum (hybrid ML-KEM) TLS** in front of a
legacy server. Old apps get quantum-safe key exchange with zero code changes.

    Browser --(X25519MLKEM768 TLS 1.3)--> PQ Shield --(HTTP)--> Legacy app

## Requirements
- Go 1.25 or newer (https://go.dev/dl/)

## Run it
    go build -o pq-shield .
    ./pq-shield -config config.example.json

Without `cert_file`/`key_file` it makes a self-signed dev certificate.
For real use, point them at a Let's Encrypt certificate.

## Config (JSON)
| key       | meaning |
|-----------|---------|
| listen    | address to listen on, default ":8443" |
| backend   | the legacy server to protect, default "http://127.0.0.1:5000" |
| cert_file | TLS certificate (optional in dev) |
| key_file  | TLS private key (optional in dev) |
| policy    | "allow_classical" (fallback for old clients) or "require_pq" (reject non-PQ clients) |

## See it working
    https://localhost:8443/__pqshield/        # live dashboard
    https://localhost:8443/__pqshield/stats   # raw JSON counts
Every response has an `X-PQ-Shield` header with the key exchange used.
The backend receives `X-PQ-Shield-Group` and `X-PQ-Shield-PQ` headers.

## Test
    go test -v ./...
