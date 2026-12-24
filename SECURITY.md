# Security Policy

## Reporting a Vulnerability or Policy Bypass

If you discover a guardrail bypass, parser crash, MCP proxy evasion, or audit-ledger flaw in `fencectl`:

- **Preferred**: Open a private GitHub Security Advisory on [`pineandpeat/fencectl`](https://github.com/pineandpeat/fencectl/security/advisories).
- **Direct Email**: Contact the maintainer at `pineandpeat.oss@gmail.com` with a minimal reproducible command or fixture.
- Never include live credentials or private keys in issue reports.

## Defense-in-Depth

`fencectl` provides deterministic pre-execution AST policy enforcement, repo poisoning detection, MCP schema pinning, and diff auditing. For executing untrusted third-party code, combine `fencectl` with OS-level isolation (containers, macOS seatbelt, Linux namespaces/seccomp).
