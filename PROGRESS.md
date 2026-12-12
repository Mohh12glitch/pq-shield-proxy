# Progress

One line per item from `pq-shield-opencode-prompt.md`. Commits are made by the owner.

| Item | Status | Commit | How to check |
|---|---|---|---|
| Fix 1: config typos are silently ignored | done (uncommitted) | — | `go test -run 'TestLoadConfigRejectsUnknownFieldsAndTrailingData|TestExampleConfigurationsLoad' ./...` |
| Fix 2: failed handshakes counted as successful connections | done (uncommitted) | — | `go test -run TestObservedConnectionsOnlyCountCompletedHandshakes ./...` |
| Fix 3: proxy hid the backend's /healthz and /readyz | done (uncommitted) | — | `go test -run 'TestHealthAndReadinessEndpoints|TestBackendHealthPathsAreForwardedNotIntercepted' ./...` |
| Fix 4: request paths rewritten before reaching the backend | done (uncommitted) | — | `go test -run 'TestProxyForwardsRequestPathsUnchanged|TestOperationalEndpointsNotReachableThroughPathVariants' ./...` |
| Fix 5: backend receives the wrong Host header | done (uncommitted) | — | `go test -run 'TestPreserveHostControlsUpstreamHostHeader|TestPreserveHostDoesNotChangeBackendTLSVerification' ./...` |
| Fix 6: low-severity noise erases important events | done (uncommitted) | — | `go test -run 'TestEventStoreEvictsOldestLowestSeverityFirst|TestClassicalEventDeduplication' ./...` |
| Fix 7: monitoring slows down under load | done (uncommitted) | — | `go test -run '^$' -bench='BenchmarkEventStore|BenchmarkAlertEngineObserveWithManyWindows' -benchmem ./...` (before/after table in PERFORMANCE.md) |
| Fix 8: server errors and panics are swallowed | done (uncommitted) | — | `go test -run TestServerErrorLog ./...` |
| Improvement 1: repo cleanup | done (uncommitted) | — | `test -f LICENSE && test ! -e FULL_REPORT.md && go test -run TestExampleConfigurationsLoad ./...` |
| Improvement 2: scan command | done (uncommitted) | — | `go test -run 'TestScan|TestNormalizeScanTarget' ./...` or `go run . scan --json example.com` |
