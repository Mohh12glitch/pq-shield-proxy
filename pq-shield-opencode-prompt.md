# Task: fix and then improve PQ Shield Proxy

You are taking over a Go project written by another AI agent. Read AGENTS.md completely, then all Go files, dashboard.html and the tests. Then start working immediately. Do not use plan mode, do not show a plan, and do not wait for approval between items. Work through Part A, then Part B, in order, until everything is done.

The owner (Mohit) does not write code. Explain everything in plain language.

## Rules
1. First create and switch to a branch: git checkout -b fixes-and-improvements. If there are uncommitted changes, stop and tell me.
2. Check command (run before and after every item): go test -count=1 ./... && go test -race -count=1 ./... && go vet ./... && test -z "$(gofmt -l .)"
3. One item at a time, one commit per item. Do NOT push, force-push or rewrite history.
4. For each fix, first write a test that fails because of the bug, confirm it fails, then fix it. Every new behaviour gets a test.
5. Never delete, skip or weaken a test to make it pass. If an old test expects behaviour this prompt changes, update it and say so in the final report.
6. Update README.md, SECURITY.md, AGENTS.md and example configs in the same commit when behaviour changes.
7. Go standard library only. No new dependencies.
8. Never weaken TLS, certificate verification or the operational CIDR check. Never claim "fully quantum-safe": only the key exchange is post-quantum.
9. I approve changing the AGENTS.md section 6 invariants only where an item below requires it.
10. After each commit, add one line to PROGRESS.md (item, commit, how to check) and include it in the next commit. If PROGRESS.md already exists, read it and continue from the first unfinished item.
11. Stop only if the check command fails and you cannot fix it, or an item cannot be done safely. If something needs a tool that is missing (such as Docker), do what you can, mark it UNVERIFIED, and continue. Never say something was tested when it was not.

## Part A: fixes

### Fix 1: config typos are silently ignored
A config of {"polcy":"require_pq"} loads without error and runs as allow_classical. In loadConfig use a json.Decoder with DisallowUnknownFields and reject trailing data after the JSON object. The error must name the bad field. All example config files must still load (add a test for that).

### Fix 2: handshakes that fail are counted as successful connections
RecordTLSConnection is called from tls.Config.VerifyConnection, which on a TLS 1.3 server runs before the handshake has finished. A client that rejects our certificate is counted as BOTH a hybrid connection and a handshake failure, which inflates PQ adoption.
Record the connection only after the handshake has completed (for example through http.Server.ConnState, counting each connection once). Test: a client that rejects the certificate adds 0 observed connections; a good client adds exactly 1, over HTTP/1.1 and over HTTP/2, including several requests on one connection.

### Fix 3: the proxy hides the backend's own /healthz and /readyz
Those two paths are answered by the proxy, so the legacy app can never serve them and normal users get 403. Move them to /__pqshield/healthz and /__pqshield/readyz, keeping the same CIDR and method checks. /healthz and /readyz must then be forwarded to the backend. Note this as a breaking change in the README.

### Fix 4: request paths are rewritten before reaching the backend
http.ServeMux answers //a//b and /a/../b with a 307 redirect instead of forwarding them. Only send requests for /__pqshield and /__pqshield/... to the ServeMux. Send everything else straight to the reverse proxy with the path unchanged, including its escaped form. Keep suspicious-path detection and request counting. Test that operational endpoints cannot be reached from a disallowed IP through any dot-segment or encoded variant.

### Fix 5: the backend receives the wrong Host header
pr.SetURL replaces the client's Host with the backend address. This breaks legacy apps that use virtual hosts, redirects, cookies or CSRF origin checks. Add a config field preserve_host (env PQSHIELD_PRESERVE_HOST), default false so nothing changes for existing users. When true, set pr.Out.Host = pr.In.Host. HTTPS backend certificate verification must still use the backend URL's hostname. Test both values.

### Fix 6: low-severity noise erases important events
With the default limit of 2000, 2000 Low events remove every High alert. One classical client creates one event per connection, so an attacker can wipe the evidence.
a) When full, evict the oldest event of the lowest severity first.
b) Record at most one classical_connection event per source IP per security_window. Counters must still count every connection.
Keep the store bounded and the API order newest-first.

### Fix 7: monitoring slows down under load
EventStore.Record prunes by scanning the whole slice twice while holding a lock (about 1.6 ms per event at 100000 events). AlertEngine.Observe scans up to 10000 windows on every call. Make pruning incremental (events are time-ordered) and prune alert windows at most once per window. Keep summary counts up to date instead of copying all events. Add benchmarks and show before and after numbers. Behaviour must not change.

### Fix 8: server errors and panics are swallowed
handshakeLogWriter replaces every non-handshake server error with "HTTP server reported an internal error", so crashes cannot be debugged. Log the panic message and stack, or the error text, with a length limit. Never log request URLs, query strings, headers or bodies.

## Part B: improvements

### Improvement 1. Repo cleanup
- Add an MIT LICENSE with the holder name Mohit Kumar Yadav.
- FULL_REPORT.md is a dated snapshot and contains a local folder path from my computer. Remove it (approved).
- Correct anything in AGENTS.md and README.md that no longer matches the code.

### Improvement 2. Scan command
Add: pq-shield scan host:port
It connects to any HTTPS server and reports the TLS version, negotiated key-exchange group, whether it is hybrid ML-KEM, certificate signature algorithm and expiry. Test separately whether the server accepts hybrid and whether it accepts classical only. Add --json. Use timeouts. Certificate verification stays on; if it fails, report that as a finding. Tests use local servers only.

### Improvement 3. Docker that is proven to work
Build the image, run docker compose up, and check with curl that the proxy, dashboard and backend work. Fix what breaks, including certificate file permissions for UID 65532. Add a CI job that builds the image. Then add a release workflow that publishes a multi-platform image to ghcr.io when I push a version tag.

### Improvement 4. Certificate reload without restart
Reload cert_file and key_file on SIGHUP. Validate with validateServerCertificate first; if the new pair is bad, keep the old one and log it. Show days until expiry on the dashboard.

### Improvement 5. Separate admin address
Optional admin_listen (default empty = current behaviour). When set, dashboard, stats, health and security APIs are served only there. Keep the CIDR check. The admin listener must use TLS with the same certificate and TLS 1.3 minimum, and must record nothing in the public connection counters.

### Improvement 6. Connection and rate limits
Optional per-IP rate limit and maximum concurrent connections, both off by default. Answer 429 when limited. Keep the per-IP state bounded.

### Improvement 7. Metrics
Add /__pqshield/metrics in Prometheus text format, written by hand, behind the same CIDR check. No source IPs or URLs in labels.

### Improvement 8. README for first-time visitors
Short explanation of "harvest now, decrypt later", a simple diagram, a 3-command quick start, and a place for a dashboard screenshot and a browser test screenshot (I will take them).

## Final report
When everything is done, give me: a table of items with commit hash and status (done / unverified / skipped), the exact commands to check it myself, and anything only I can do (browser test, screenshots, pushing, version tag).
