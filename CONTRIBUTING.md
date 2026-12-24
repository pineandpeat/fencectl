# Contributing to fencectl

Contributions are warmly welcomed — especially:

1. **Red-team bypass cases & false-positive reports** (real commands, repo poisoning payloads, or MCP tool descriptions).
2. **New AI coding agent adapters** (config paths in `internal/scanner/scan.go`, hook dialects in `internal/hook/adapters.go`, installer targets in `internal/agents/registry.go`).
3. **Additional diff-gate rules** (secret patterns, test-tampering patterns across languages, security anti-patterns).

## Local Checks

```bash
go vet ./...
go test -v -race ./...
go build -o bin/fencectl ./cmd/fencectl
```

Please include regression tests for every new rule, bypass fix, or agent adapter.
