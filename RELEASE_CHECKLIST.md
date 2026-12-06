# PQ Shield Proxy release checklist

Complete this checklist for each release candidate. A checked item records a
review or validation result; it does not by itself establish production
readiness.

## Build and tests

- [ ] CI formatting check passes (`gofmt -l` reports no files).
- [ ] Unit and integration tests pass (`go test -count=1 ./...`).
- [ ] Race detection passes (`go test -race -count=1 ./...`).
- [ ] Static analysis passes (`go vet ./...`).
- [ ] Release binary builds from the reviewed source (`go build -trimpath`).
- [ ] Review the generated function coverage report, especially TLS setup,
      certificate validation, policy enforcement, proxy error handling,
      operational endpoint authorization, and security event processing.
- [ ] Confirm feature-specific tests exist for each feature included in this
      release; do not mark unimplemented features as validated.

## Security and dependencies

- [ ] `govulncheck` completes and all reachable findings are triaged.
- [ ] `gosec` completes and findings are fixed or documented with rationale.
- [ ] Secret scanning completes; rotate any exposed credential and assess its
      history exposure. Never paste secret values into logs or issue reports.
- [ ] Review Go module, GitHub Actions, and Docker base-image dependency update
      pull requests manually. Dependabot does not auto-merge or apply updates.
- [ ] Review `go.mod` and `go.sum` changes and verify no unapproved runtime
      dependency was introduced.
- [ ] Confirm TLS 1.3 enforcement, hybrid negotiation, classical fallback or
      rejection behavior, certificate validation, backend TLS verification,
      and handshake-failure handling using the tests relevant to this release.
- [ ] Review security-sensitive configuration defaults and ensure example
      configuration contains no real credentials.

## Configuration and deployment

- [ ] Validate the example configuration files against the current binary.
- [ ] Verify production certificate and key loading, validity, and deployment
      permissions.
- [ ] Verify the backend URL and trust configuration; HTTPS certificate
      verification remains enabled.
- [ ] Review Docker build and runtime configuration, including exposed ports,
      health checks, and secret handling.
- [ ] Check startup, readiness, shutdown, and operational endpoint behavior.

## Documentation and release notes

- [ ] README installation, configuration, TLS, backend, dashboard, and test
      instructions match the release.
- [ ] Document security limitations and any operationally significant changes.
- [ ] Release notes describe user-visible changes, configuration changes, and
      known issues without overstating post-quantum guarantees.
