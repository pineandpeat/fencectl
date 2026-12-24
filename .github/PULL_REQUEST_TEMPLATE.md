## Summary

- What does this PR change or add?

## Security & Regression Checklist

- [ ] Added unit / adversarial regression tests (`internal/policy/policy_test.go`, `internal/scanner/scan_test.go`, etc.)
- [ ] Preserves fail-closed semantics (invalid/malformed input never defaults to `allow`)
- [ ] `go vet ./...` and `go test -v -race ./...` pass locally
