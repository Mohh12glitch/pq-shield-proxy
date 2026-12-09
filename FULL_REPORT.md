# PQ Shield Proxy — Full Project and Validation Report

**Report date:** 2026-12-09

**Status:** Snapshot of the local working tree and validation performed on
2026-12-09. This report is not updated automatically and should not be treated
as current validation after later project changes.

**Project directory:** `/home/mohit/Projects/https security/files(1)`

**Repository:** `https://github.com/Mohh12glitch/pq-shield-proxy`

**Scope:** Current local checkout, prior audit findings supplied in this session, previous phase work recorded in the project, and validation rerun for this report.

> This report describes the local working tree only. No commit, push, branch,
> pull request, or GitHub modification was made. The local working tree has
> pending changes that the project owner can review and commit manually.

## Executive summary

The current local project is a Go TLS reverse proxy with hybrid
`X25519MLKEM768` key exchange, a single configured backend, an embedded
operational dashboard, bounded in-memory security monitoring, deployment
examples, CI workflows, and performance tests.

The Go toolchain is set to **1.27.4**. The prior Go 1.25.14 vulnerability
findings are no longer reported by the current `govulncheck` run. The local
unit/integration suite, race detector, vet, gosec, formatting checks, module
checks, and release-style Linux build passed during this audit. Test coverage
was **85.3% of statements**.

This is not a production-readiness certification. At the time of this
snapshot, Docker image build and container smoke testing were blocked because
no Docker daemon was available; Docker Compose was not installed. A local
Gitleaks executable was also unavailable. The repository's security workflow
is configured to run a secret scan, but no new GitHub workflow run was
performed. These are snapshot validation results, not permanent properties of
the machine. The project still has documented limits including no built-in
user authentication, process-local statistics/events, one backend per
instance, and classical certificate authentication.

## Current implementation inventory

### Proxy and TLS

- Public listener requires TLS 1.3.
- `allow_classical` offers hybrid `X25519MLKEM768` and allows documented
  classical fallback; `require_pq` configures only the hybrid group.
- Listener certificate loading checks certificate/key matching and relevant
  validity and usage constraints. A temporary self-signed certificate is
  available for development when no listener certificate is configured.
- Hybrid key exchange is distinct from certificate signature algorithms and
  does not make certificates or TLS authentication post-quantum.
- HTTPS upstream verification remains enabled, including hostname checking;
  an additional private CA bundle can be configured.
- Plain HTTP upstreams require explicit opt-in.
- Forwarding headers supplied by clients are sanitized before proxy headers
  are generated. Logs and operational responses avoid exposing backend paths,
  query strings, and internal errors.
- The HTTP server and upstream transport use bounded timeouts and connection
  pool settings. Graceful shutdown and request cancellation have tests.

### Dashboard and operations

- The embedded dashboard is at `/__pqshield/`; request statistics are at
  `/__pqshield/stats` and refresh every two seconds.
- `/healthz` is a process liveness endpoint. `/readyz` performs the configured
  bounded GET/HEAD backend probe.
- Security APIs expose event summaries, recent events, inventory, and threat
  summaries as JSON.
- Dashboard, stats, health, readiness, and security API access is restricted
  by the configured TCP-peer CIDR allowlist. This is network filtering, not
  user authentication.
- Dashboard counters, security events, alert state, and PQ adoption history
  are in memory and reset on restart.

### Security monitoring

- Events are concurrency-safe and bounded by count and retention.
- Monitoring records TLS connection groups/versions, classical connections,
  handshake failures, backend failures/timeouts, selected repeated failures,
  suspicious request patterns, uncommon methods, and request-rate thresholds.
- Alert thresholds and cooldowns limit repeated local alert events. No external
  notification service is configured.
- Cryptographic inventory distinguishes observed key exchange from the
  signature algorithm encoded in the configured certificate.
- Per-source rate tracking is bounded. This audit added tests for stale-source
  pruning and oldest-source eviction.

### Deployment and automation

- `Dockerfile` uses `golang:1.27.4-alpine`, sets `GOTOOLCHAIN=local`, copies
  the Go package sources and dashboard, then builds a static binary.
- The final image uses `scratch`, includes system CA certificates, and runs as
  UID 65532.
- Compose provides a local Nginx backend and development configuration.
- CI is configured for formatting, tests with coverage, race detection, vet,
  and binary build. Security workflow pins govulncheck v1.10.0 and gosec
  v2.30.0; Dependabot checks Go modules, GitHub Actions, and Docker weekly.
- `go.mod` contains no application `require` directives and there is no
  `go.sum`; the application uses the standard library only.

## Phase-by-phase status

| Phase | Current evidence and status |
|---|---|
| 1 — TLS reverse proxy | Implemented in the current proxy: TLS 1.3 listener, hybrid/fallback policies, backend proxying, configuration validation, and upstream TLS verification. Covered by TLS and backend tests. |
| 2 — dashboard redesign | Embedded dashboard and live statistics exist. Dashboard integration tests check the monitoring content and API access. |
| Documentation conversion | Developer documentation is present as Markdown in `docx/PQ_Shield_Proxy_Developer_Guide.md`; this project tree has no DOCX output. |
| 3 — security audit/hardening | Header sanitation, safe logging, TLS/backend validation, operational CIDR controls, bounded state, and security tests are present. The audit did not certify the service or remove documented limitations. |
| 4 — integration/deployment | Health/readiness, graceful shutdown, backend tests, Dockerfile, Compose example, and deployment docs exist. Image build and container smoke tests remain unverified because the local Docker daemon is absent. |
| 5 — threat monitoring | Local event store, threat monitor, inventory, APIs, thresholds, cooldowns, dashboard hooks, and tests exist. Persistence and external alert delivery are not implemented. |
| 6 — enterprise access/scalability | **Not complete.** The current code does not provide administrator authentication, RBAC, secure sessions, multi-application routing/management, SQLite persistence, or an administrative audit log. The project docs disclose that monitoring endpoints have no built-in authentication. |
| 7 — cryptographic migration management | **Partial.** The proxy records observed TLS versions/groups and supports a global TLS policy. It does not provide per-application policy management, application migration assessments, or CSV/PDF migration report exports. |
| 8 — CI/security automation | Workflows, Dependabot, CI checks, govulncheck, gosec, and Gitleaks action configuration are present locally. No GitHub Actions run was triggered for these unpushed local changes. Local Gitleaks was unavailable. |
| 9 — performance/scalability | Benchmarks, concurrent traffic tests, recovery/cancellation/shutdown tests, connection-pool checks, and `PERFORMANCE.md` exist. No long-duration soak test, peak RSS study, inbound connection cap, or multi-application routing benchmark is present. |

## Findings from the previous comprehensive audit

The prior audit report compared an uploaded candidate set with GitHub `master`
at the then-reviewed commit `af8b26da3aa7ce89d81750c38f5d2b8715415eda`. It
identified a stale Go 1.25 declaration, a Dockerfile that copied too few Go
files, a failing security scan due to the Go/gosec version mismatch, and an
inconsistently named/stale `AGENTS(1).md`.

The local working tree now addresses those findings:

- `go.mod`, both workflows, Docker build configuration, README, developer
  guide, and agent instructions agree on Go 1.27.4 or use `go.mod` as the CI
  version source.
- `GOTOOLCHAIN=local` is set in both workflows and in the Docker build stage.
- The Docker build copies package Go sources; `.dockerignore` excludes test
  files and secret/config material from the image build context.
- gosec remains v2.30.0. govulncheck is pinned to v1.10.0 in CI.
- The tracked `AGENTS(1).md` file was removed from the working tree and a
  replacement `AGENTS.md` was created. Git reports this as a deleted old path
  plus an untracked new path; the rename is not staged.
- Two tests now cover per-source state pruning and eviction.

The previous audit reported the Go 1.25.14 advisory set as 11 standard-library
findings (`GO-2026-6859`, `GO-2026-6809`, `GO-2026-6617`, `GO-2026-6613`,
`GO-2026-6612`, `GO-2026-6611`, `GO-2026-6610`, `GO-2026-6608`,
`GO-2026-6607`, `GO-2026-6605`, `GO-2026-6603`), plus package/module findings
`GO-2026-6609`, `GO-2026-6604`, `GO-2026-6600`, and `GO-2026-6599`. A fresh
govulncheck run on the current Go toolchain returned **No vulnerabilities
found**. The current application module still has no third-party runtime
dependencies.

The audit's GitHub comparison is historical. GitHub was not modified, and this
report does not assert that the current remote branch has received these local
changes.

## Files changed in the current local work

Pending local changes carried into this report (all unstaged):

- `.github/workflows/ci.yml` — set `GOTOOLCHAIN=local`.
- `.github/workflows/security.yml` — set `GOTOOLCHAIN=local`; use govulncheck
  v1.10.0; retain gosec v2.30.0.
- `AGENTS(1).md` — tracked file deleted from the working tree.
- `AGENTS.md` — untracked replacement with the Go baseline and connection-pool
  configuration guidance aligned with code.
- `Dockerfile` — copy the Go package sources and set local toolchain mode.
- `README.md` — document the Go 1.27.4 baseline.
- `docx/PQ_Shield_Proxy_Developer_Guide.md` — align its Go baseline.
- `go.mod` — set `go 1.27.4`.
- `security_test.go` — test bounded per-source pruning and eviction.
- `FULL_REPORT.md` — this report, intentionally created at the owner's request;
  untracked and pending owner review.

The old/new agent-instructions paths are left unstaged so the owner can review
and choose how to stage them. No changes are committed.

No runtime dependencies were changed or added. The gosec and govulncheck
versions above are scanner-tool versions, not application dependencies.

## Validation rerun for this report

Toolchain: `go1.27.4-X:nodwarf5 linux/amd64`.

| Check | Result |
|---|---|
| `GOTOOLCHAIN=local go version` | Pass; selected Go 1.27.4 locally. |
| `go test -count=1 -coverprofile=... -covermode=atomic ./...` | Pass; 85.3% statement coverage. Coverage file was written under `/tmp`, not into the repository. |
| `go test -race -count=1 ./...` | Pass. |
| `go vet ./...` | Pass. |
| `govulncheck ./...` | Pass; no vulnerabilities found. |
| `gosec ./...` | Pass; 0 issues, 1 existing targeted `#nosec G304` annotation for the operator-selected startup config path. The scanner binary's Go build metadata identifies module v2.30.0. |
| Linux release-style build (`CGO_ENABLED=0 GOOS=linux go build -trimpath ...`) | Pass. |
| `go mod verify` | Pass. |
| `go mod tidy -diff` | Pass; no module changes required. |
| `gofmt -l .` | Pass; no unformatted Go files reported. |
| `git diff --check` | Pass. |
| Example JSON configs | Pass; all `config*.json` files parsed. |
| Compose YAML syntax | Pass using PyYAML parsing. This does not replace `docker compose config`. |
| Docker image build | **Not run successfully in this snapshot.** Docker CLI could not connect because `/var/run/docker.sock` was absent. The equivalent static Linux Go build passed, but it is not an image build. Re-run when a daemon is available. |
| Docker Compose validation/runtime smoke | **Not run in this snapshot.** Docker Compose was not installed. Re-run when Compose is available. |
| Local secret scan | **Not run in this snapshot.** `gitleaks` was not installed. The Gitleaks GitHub Actions job remains configured, but no new remote workflow run was triggered. |

The gosec `#nosec G304` line predates this report and is a narrow annotation
around reading the config file explicitly selected by the operator. No new
suppression was added. gosec reported no active issues.

## Performance measurements

### Fresh single-run benchmarks

Measured while preparing this report on Linux/amd64, Go 1.27.4, AMD Ryzen 3
7320U. Command: `go test -run '^$' -bench=. -benchmem -count=1 ./...`.
These are one-run local samples, not capacity promises.

| Benchmark | Throughput | Time/op | B/op | Allocs/op |
|---|---:|---:|---:|---:|
| HTTP backend, idle pool 2 | 10,781 req/s | 92.758 µs | 50,728 | 139 |
| HTTP backend, idle pool 32 | 17,786 req/s | 56.224 µs | 46,590 | 120 |
| HTTPS backend, idle pool 2 | 2,845 req/s | 351.442 µs | 85,298 | 356 |
| HTTPS backend, idle pool 32 | 16,595 req/s | 60.259 µs | 48,013 | 126 |
| TLS 1.3 hybrid `X25519MLKEM768` | 1,041 handshakes/s | 960.489 µs | 123,074 | 857 |
| TLS 1.3 classical `X25519` | 1,494 handshakes/s | 669.257 µs | 76,303 | 840 |

The benchmark uses local in-process handlers and does not measure public-listener
TLS for every proxied request, production network conditions, physical log I/O,
or peak resident memory.

### Earlier results already recorded in `PERFORMANCE.md`

That report records three-run medians from 2026-12-06. It reported 14,345 and
22,094 req/s for HTTP idle pools 2 and 32; 3,035 and 15,059 req/s for HTTPS;
972 hybrid and 1,231 classical handshakes/s. Its sustained and spike test run
reported 17,509 req/s at 32 workers and 19,639 req/s at 128 workers. These
historical figures use a different benchmark run and should not be compared
directly with the fresh single-run samples above.

## Current known limitations and follow-up items

1. **Container validation (not completed in this snapshot):** Build and run the
   image when Docker is available, verify the non-root UID and CA bundle in the
   final image, and execute the backend/TLS/readiness/shutdown smoke tests.
2. **Secret scan (not completed in this snapshot):** Run Gitleaks locally or
   run the configured workflow against the exact reviewed commit after the
   owner decides whether to publish these local changes.
3. **No built-in operator authentication:** operational endpoints rely on a
   TCP-peer CIDR allowlist. Put them behind appropriate network controls.
4. **Single backend and global policy:** multi-application routing and
   per-application policy management remain future work.
5. **No durable store:** monitoring events, counters, alert cooldowns, and
   adoption history reset at process restart.
6. **Classical certificate authentication:** hybrid key exchange does not
   provide post-quantum certificates or signatures.
7. **Resource limits:** request/response bodies stream without a global size
   limit; there is no global inbound connection or goroutine cap. Validate
   edge limits for the target deployment.
8. **Capacity evidence:** no long-duration soak, peak RSS study, or production
   traffic test has been performed.
9. **Coverage gaps:** overall statement coverage is 85.3%; `main()` is not
   covered as an entrypoint, and some configuration/error branches remain
   uncovered. The per-source pruning and eviction functions are now covered.
10. **Remote state:** local changes are not on GitHub. No current remote branch
    or GitHub Actions status was queried or changed for this report.

## Final assessment

The earlier Go-toolchain/security-scan failure is corrected in this local
checkout, and current local Go tests and static security checks pass. The local
Dockerfile correction has a successful equivalent static build, but the image
and runtime are not validated. Enterprise authentication, persistence,
multi-application policy management, and migration report exports remain
unimplemented. The project should therefore be treated as **locally validated
for the checks listed above, but not fully deployment- or production-verified**.
