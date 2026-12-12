# PQ Shield Proxy performance and scalability

This report records reproducible local measurements for the current
single-backend proxy. The results are specific to the machine and test setup
below; they are not production capacity guarantees.

## Reproduce

Run from the repository root:

```sh
go test ./...
go test -race ./...
go vet ./...
go test -bench=. -benchmem ./...
```

For more stable benchmark comparisons, repeat each benchmark and compare the
median:

```sh
go test -run '^$' -bench=. -benchmem -count=3 ./...
go test -run '^$' -bench=BenchmarkProxyThroughput -benchmem -count=3 ./...
go test -run '^$' -bench=BenchmarkTLS13Handshake -benchmem -count=3 ./...
go test -run '^TestProxySustainedTrafficAndSpike$' -count=5 -v ./...
```

To collect profiles for a longer benchmark run:

```sh
go test -run '^$' -bench=BenchmarkProxyThroughput -benchmem -cpuprofile=/tmp/pqshield-cpu.out -memprofile=/tmp/pqshield-heap.out ./...
go tool pprof /tmp/pqshield-cpu.out
go tool pprof /tmp/pqshield-heap.out
```

`ns/op` is the benchmark's mean elapsed time per operation, and the custom
`req/s` or `handshakes/s` metric reports aggregate throughput. `B/op` and
`allocs/op` report allocations attributed to each operation; they do not report
peak resident memory. Use the heap profile or an external process monitor for
resident-memory measurements.

## Local results

Measured 2026-12-06 on Linux/amd64, Go `go1.27.4-X:nodwarf5`, an AMD Ryzen 3
7320U, with 8 logical CPUs reported by `nproc`. Throughput and handshake figures
below are medians from three one-second benchmark runs (`-benchmem -count=3`).

### Proxy throughput by backend and idle pool

Both cases use an active upstream connection cap of 256. The `idle_2` case
reproduces Go's default per-host idle pool size; `idle_32` is the configured
default now used by PQ Shield.

| Backend | Idle upstream connections/host | Median throughput | Median time/op | Median B/op | Median allocs/op |
|---|---:|---:|---:|---:|---:|
| HTTP | 2 | 14,345 req/s | 69.711 µs | 51,232 | 141 |
| HTTP | 32 | 22,094 req/s | 45.261 µs | 46,594 | 120 |
| HTTPS | 2 | 3,035 req/s | 329.475 µs | 87,327 | 379 |
| HTTPS | 32 | 15,059 req/s | 66.404 µs | 48,001 | 126 |

In this setup, retaining 32 idle connections improved median throughput by
about 54% for HTTP and about 4.96x for HTTPS relative to an idle pool of 2. The
HTTPS result also reduced allocations because the proxy reused upstream TLS
connections instead of frequently creating new ones.

### Fresh TLS 1.3 handshake cost

Each operation creates a new TCP connection and completes one TLS 1.3 handshake
against the local proxy listener. The hybrid client offers
`X25519MLKEM768`; the classical client offers `X25519` only. The local test
certificate is trusted by the benchmark client.

| Negotiated group | Median handshake time | Median throughput | Median B/op | Median allocs/op |
|---|---:|---:|---:|---:|
| X25519MLKEM768 | 1.029 ms | 972 handshakes/s | 122,443 | 856 |
| X25519 | 0.813 ms | 1,231 handshakes/s | 76,175 | 840 |

On this host, a fresh hybrid handshake took about 27% longer than a fresh
classical handshake. This measures handshake cost only; it does not imply that
the hybrid exchange provides quantum-safe authentication or certificates.

### Concurrent traffic sample

`TestProxySustainedTrafficAndSpike` sent requests through the proxy handler to
a local HTTP backend. One observed run reported:

| Stage | Requests | Concurrent workers | Throughput | p50 | p95 | p99 |
|---|---:|---:|---:|---:|---:|---:|
| Sustained batch | 3,200 | 32 | 17,509 req/s | 1.20 ms | 4.66 ms | 8.41 ms |
| Spike batch | 1,536 | 128 | 19,639 req/s | 3.04 ms | 16.35 ms | 23.74 ms |

These timings include the in-process handler and local backend round trip. They
are one test run rather than a statistically controlled latency study.

### Security monitoring overhead

These benchmarks isolate the in-memory monitoring work from the proxy network
path. Before the optimisation, each `EventStore.Record` call scanned the whole
event slice twice while holding the store lock, `EventStore.Summary` copied and
re-cloned every stored event, and `AlertEngine.Observe` scanned every alert
window on every call. The changes prune only the expired front of the
time-ordered event slice, keep severity/category counts incrementally, and scan
alert windows at most once per alert window.

Measured 2026-12-13 on Linux/amd64, Go `go1.27.5-X:nodwarf5`, AMD Ryzen 3 7320U,
with `go test -run '^$' -bench='BenchmarkEventStore|BenchmarkAlertEngineObserveWithManyWindows' -benchtime=200x -benchmem`.
"Before" is the Fix 6 code with severity-aware eviction; "after" adds the
incremental pruning and counting.

| Benchmark | Before | After |
|---|---:|---:|
| `Record` at 100,000 stored events (`Low`) | 4.58 ms/op | 701 ns/op |
| `Record` at 100,000 stored events (`High`) | 4.64 ms/op | 635 ns/op |
| `Summary` at 100,000 stored events | 8.43 ms/op, 11.2 MB/op | 399 ns/op, 512 B/op |
| `AlertEngine.Observe` with 10,000 windows | 134 µs/op | 1.57 µs/op |

The stored-event cap, retention expiry, severity-aware eviction, summary counts
and newest-first API order are unchanged; only the work done per operation
changed.

## What the tests cover

- HTTP and certificate-verified HTTPS upstream proxy benchmarks.
- Separate hybrid and classical TLS 1.3 handshake benchmarks.
- Sustained concurrent requests and a higher-concurrency spike.
- A backend connection reset followed by successful recovery.
- Request-context cancellation reaching the backend.
- Independent handler/backend configurations exercised concurrently.
- Enforcement and validation of the configured per-host connection limit.
- Incremental event-store pruning, severity-aware eviction and summary counting
  at the 100,000-event cap.
- Alert-engine observation with 10,000 live windows.
- Graceful shutdown waiting for an active request to finish.
- Existing tests for large request/response bodies, backend timeout and
  unavailability, dashboard traffic statistics, and concurrent TLS clients.

Run these tests with `-race` to exercise concurrent proxy state and event
monitoring. The project currently supports one backend per proxy configuration;
the independent-backend test uses separate handler instances and does not test
multi-application routing.

## Resource settings and known limits

The upstream `http.Transport` now retains up to 32 idle connections per host
and limits active connections to 256 per host by default. Configure
`backend_max_idle_conns_per_host` and `backend_max_conns_per_host` in JSON or
with `PQSHIELD_BACKEND_MAX_IDLE_CONNS_PER_HOST` and
`PQSHIELD_BACKEND_MAX_CONNS_PER_HOST`. Idle connections cannot exceed the active
connection limit. The cap limits upstream sockets; requests can still wait for
a connection while their incoming handlers remain active.

The HTTP server already sets a 10 second header-read timeout, a 60 second idle
timeout, and a 1 MiB maximum header size. Upstream dialing has a 5 second
timeout, TLS handshakes have a 10 second timeout, and the response-header
timeout is configurable. Request and response bodies remain streaming and have
no global size limit, to preserve large legacy application payloads. There is
no global inbound connection or goroutine cap, and this phase does not perform
a long-duration soak test or measure peak RSS. These remain operational limits
to evaluate for a particular deployment.

Results vary with CPU, Go version, backend latency, TLS certificate setup,
concurrency, logging destination, and network path. The throughput benchmark
uses `httptest.ResponseRecorder` at the public handler and discards formatted
JSON logs; it does not include public-listener TLS on every request or physical
log I/O. The separate handshake benchmark measures fresh client TLS handshakes.
