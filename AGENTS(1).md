# AGENTS.md — PQ Shield Proxy

Instructions for AI coding agents (opencode, Claude Code, Codex, Cursor and similar). Read all of it before changing anything.

## 1. Quick facts

- **What:** a Go reverse proxy that terminates client TLS 1.3 and prefers the hybrid post-quantum key exchange `X25519MLKEM768` (ML-KEM, FIPS 203, plus X25519), then forwards to an unchanged legacy backend.
- **Flow:** `Client --(TLS 1.3, hybrid KEX if supported)--> PQ Shield --(http:// or https://)--> Backend`
- **Stack:** Go 1.25+, standard library only, a single `main` package. No third-party dependencies.
- **Test command:** `go test ./...` (must pass before every commit).
- **Default port:** `:8443`. Dashboard at `/__pqshield/`, JSON stats at `/__pqshield/stats`.
- **Branch:** `master`. Repo: https://github.com/Mohh12glitch/pq-shield-proxy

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
| `main.go` | All logic: config, TLS setup, reverse proxy, stats, endpoints, `main()` (about 365 lines) |
| `main_test.go` | Tests, using `httptest` with a real TLS shield and a fake backend (about 218 lines) |
| `dashboard.html` | Live dashboard, embedded into the binary with `//go:embed` |
| `config.example.json` | Backward-compatible local development config |
| `config.development.example.json` | Local development config |
| `config.production.example.json` | Production-oriented HTTPS config template |
| `Dockerfile`, `docker-compose.yml` | Minimal container image and local demo stack |
| `go.mod` | `module pq-shield-proxy`, `go 1.25` |
| `README.md` | User-facing docs |
| `SECURITY.md` | Security model and deployment checklist |
| `.gitignore` | Keeps binaries, keys, certificates and local configs out of git |

`config.example.json` currently contains:

```json
{
  "listen": ":8443",
  "backend": "http://127.0.0.1:5000",
  "cert_file": "",
  "key_file": "",
  "policy": "allow_classical",
  "allow_insecure_backend": true,
  "backend_ca_file": "",
  "health_check_path": "/",
  "health_check_method": "HEAD",
  "health_check_timeout": "3s",
  "backend_response_header_timeout": "30s"
}
```

## 4. Commands

```
go test ./...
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

To test `require_pq`, copy the example config to a new file, change `policy`, and delete that file afterwards (see section 8).

## 5. Configuration reference

| Field | Meaning | Default |
| --- | --- | --- |
| `listen` | Public TLS listener address | `:8443` |
| `backend` | Absolute `http://` or `https://` URL | `https://127.0.0.1:5000` |
| `cert_file`, `key_file` | Listener certificate and key. Set both or neither. Neither gives a self-signed dev certificate (30 days, `localhost`, `127.0.0.1`, `::1`) | empty |
| `policy` | `allow_classical` or `require_pq` | `allow_classical` |
| `allow_insecure_backend` | Must be `true` to allow an `http://` backend | `false` |
| `backend_ca_file` | Optional PEM CA bundle appended to system roots for HTTPS backends | empty |
| `health_check_path` | Backend path probed by `/readyz`, with no query or fragment | `/` |
| `health_check_method` | `GET` or `HEAD` used by `/readyz` | `HEAD` |
| `health_check_timeout` | Active readiness probe timeout, maximum 30 seconds | `3s` |
| `backend_response_header_timeout` | Maximum wait for upstream response headers, maximum 5 minutes | `30s` |

`Config.validate` rejects: an unknown policy, a relative or hostless backend URL, a scheme other than http or https, embedded credentials, a URL fragment, `http://` without the opt-in flag, only one of cert or key, unsafe probe paths/methods, and invalid timeouts. Environment variables prefixed with `PQSHIELD_` override corresponding JSON fields; see README for the full list.

## 6. Security invariants (do not change without explicit approval)

Each of these is deliberate and, where noted, covered by a test. If a task requires touching one, say so plainly, then update the code, the test and the docs together.

**TLS**
1. The listener enforces TLS 1.3 minimum.
2. `require_pq` allows only `X25519MLKEM768`. `allow_classical` prefers `X25519MLKEM768`, then `X25519`, then `CurveP256`. Tested.
3. Never use `InsecureSkipVerify` in non-test code. HTTPS backend certificates and hostnames are always verified. It appears only on the test client in `main_test.go`.
4. Plain-HTTP backends stay opt-in through `allow_insecure_backend`. Only the example config enables it.

**Headers and data exposure**
5. `X-PQ-Shield-Group` and `X-PQ-Shield-PQ` are set (overwritten) on the outbound request, never trusted from the client. Responses get `X-PQ-Shield` and `X-Content-Type-Options: nosniff`.
6. Stats expose only the backend scheme and host, never its path or query. Tested with a secret in the URL.
7. Backend failures return a generic `502 backend unavailable`. Details go to the log only. `context.Canceled` is not counted as a backend failure.

**Endpoints**
8. Dashboard, stats, liveness and readiness endpoints accept GET and HEAD only (405 with `Allow: GET, HEAD` otherwise). Tested.
9. Dashboard and stats requests do not count as proxied traffic. Tested.
10. The dashboard response carries a restrictive `Content-Security-Policy` (`default-src 'none'`, `connect-src 'self'`, `frame-ancestors 'none'`; inline script and style are allowed because the dashboard is one embedded file), plus `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. Do not loosen it. Tested for presence.
11. The dashboard route uses the exact-match pattern `/__pqshield/{$}`. Do not "simplify" it, or it will swallow every path under `/__pqshield/`.
12. The stats JSON field names (`started`, `total_requests`, `pq_protected`, `classical_only`, `by_key_exchange_group`, `policy`, `tls_version`, `backend`, `backend_status`, `backend_checked_at`) are a public contract with the dashboard. Rename one only if you update `dashboard.html` and the tests in the same change. `backend_status` is `awaiting_request`, `connected` or `unavailable`.
    `TestDashboardServedAndDoesNotCountAsTraffic` also requires the served page to contain the text `Security overview` (it is in the `<title>`), so keep it. The dashboard may use only inline CSS and JS and same-origin `fetch`: the CSP blocks external fonts, images (including `data:` URLs), scripts and requests. Show only real counters, never estimated or placeholder numbers.

**Concurrency and counting**
13. All stats access goes through the mutex. `snapshot()` returns a lock-free copy including a copied `ByGroup` map. Tested. Never return a struct that contains the mutex.
14. Counters count HTTP requests, not visitors or TLS handshakes. Say so in any UI or doc text.

**Hardening**
15. Keep `ReadHeaderTimeout`, `IdleTimeout`, `MaxHeaderBytes`, and the backend transport timeouts (dial, TLS handshake, response header).
16. `/healthz` is process liveness; `/readyz` actively probes the configured backend path and returns generic status only. The configured path/method must be safe for repeated requests.

## 7. Code and test rules

- Run `gofmt`. Keep functions small and named for what they do. Comment the *why* on security-relevant lines.
- Every behaviour change needs a test in `main_test.go`. Reuse `startShield(t, policy)` and `testClient(curves...)`.
- Tests must be deterministic and run offline.
- Do not log secrets, private keys, request bodies, or backend URLs that could contain credentials.
- Update `README.md`, `SECURITY.md`, `config.example.json` and the tables in this file in the same change as the code.
- Do not add a dependency unless the owner approves it and you state the reason (for example `golang.org/x/crypto/acme/autocert` for Let's Encrypt).

**Definition of done** for any task:
1. `go test ./...`, `go vet ./...` and `gofmt -l .` are all clean.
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

**Done:** hybrid ML-KEM TLS listener, two policy modes, reverse proxy, per-request key-exchange logging, JSON stats, live dashboard, config validation, backend readiness/liveness checks, environment configuration, Docker templates, automated tests, README, SECURITY.md, `.gitignore`.

**To do, in the owner's order of interest:**

1. **Real browser test.** Chrome and Firefox both offer ML-KEM hybrid. Confirm `X25519MLKEM768` shows in the stats and take a screenshot for the README.

2. **Docker.**
   - Multi-stage build: `golang:1.25` builder, `CGO_ENABLED=0`, tiny final image (distroless static or scratch), non-root user, `EXPOSE 8443`.
   - Add a `.dockerignore`.
   - Build for `amd64` and `arm64`, publish to GHCR (https://ghcr.io) or Docker Hub (https://hub.docker.com).
   - Document that inside a container `127.0.0.1` is the container itself, so `backend` must be the real backend address, and that certificates and the config file are mounted in.
   - Docker may be unavailable in your sandbox. If so, say so and ask the owner to run the build and paste the output.

3. **Let's Encrypt.** Automatic certificates through `golang.org/x/crypto/acme/autocert` (https://pkg.go.dev/golang.org/x/crypto/acme/autocert) or certmagic (https://github.com/caddyserver/certmagic). Needs a domain and a VPS with ports 80 and 443 to test.

4. **Rejected-visitors counter.** Careful: in `require_pq` a classical-only client fails during the TLS handshake, before any HTTP handler runs, so the normal request counter never sees it. Count it at handshake level, for example in `tls.Config.GetConfigForClient`, which can inspect the client's offered groups. Add the field to the stats JSON, the dashboard and the tests together.

5. **Repo polish.** Add a LICENSE (ask the owner which one), a repo description and topics, and a GitHub Actions workflow that runs `go test`, `go vet` and `gofmt -l .` on every push.

6. **Access control for `/__pqshield/`.** It is open on the public listener today and the docs tell operators to restrict it with network controls. A built-in option (separate admin listener or a token) would be a real improvement.

**Known limitations to keep documenting honestly:** certificates are classical, counters live in memory and reset on restart, the dashboard is an operational metric and not an audit log, and there is no rate limiting.

## 10. Git etiquette

- Small, focused commits with clear messages, for example `Add rejected-handshake counter`.
- Run the checks in section 7 before committing.
- Do not push, force-push, rewrite history or delete branches without the owner's explicit go-ahead. Pushing uses the GitHub CLI (`gh`) already set up on their machine.
- Security questions and vulnerability reports follow `SECURITY.md`. Never paste real keys or customer data into issues, commits or chat.
