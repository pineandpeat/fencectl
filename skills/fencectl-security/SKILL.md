---
name: fencectl-security
description: >-
  Local-first 7-layer security control plane & OS kernel sandbox for 12 AI coding agent ecosystems: scan repos/CI for poisoning (.git/config, package.json, GHA Clinejection, Unicode/Glassworm/ANSI), guard Bash/PowerShell/Read/Write/Edit/WebFetch calls, confine untrusted commands in Seatbelt/Landlock + anti-SSRF egress allowlist, proxy stdio & HTTP/SSE MCP servers against tool/response injection & rug pulls, gate git diffs, and emit Ed25519 signed audit attestations.
---

# fencectl v1.0.0 — Security Audit, Sandbox & Guardrail Workflow

Use `fencectl` (8.3 MB single static Go binary, 0 cloud dependencies, fail-closed) whenever you open an untrusted repository, connect an MCP server, run untrusted builds/scripts, or prepare a pull request with AI coding agents.

## 1. Install `fencectl`

```bash
brew install pineandpeat/tap/fencectl
# or Go 1.24+:
go install github.com/pineandpeat/fencectl/cmd/fencectl@v1.0.0
```

## 2. Pre-Open Repo, Config & CI Poisoning Audit (12 AI Ecosystems)

```bash
fencectl scan .
fencectl lock            # SHA-256 pin AGENTS.md, CLAUDE.md, SKILL.md, hooks & MCP configs
fencectl lock --verify   # Detect silent skill/config drift in pre-commit or CI
```

Detects:
- Auto-executing `SessionStart`/`Init` hooks & VS Code `folderOpen` tasks (JSONC & UTF-8 BOM normalized)
- Poisoned `.git/config` & nested bare repos (`CVE-2026-45033`), `package.json` lifecycle scripts, `.github/workflows/*.yml` AI triage `Clinejection` (`CVE-2026-12537`), and untrusted remote JSON `$schema`
- Invisible Unicode Tags (`U+E0000..U+E007F`), BiDi Trojan Source, Glassworm Variation Selectors, raw `0x1b`/C1 ANSI & OSC 52 clipboard hijacks, CamoLeak Markdown image exfil (`CVE-2025-59145`), and Mermaid/SVG XSS

## 3. OS Kernel Sandbox & Anti-SSRF Domain-Allowlist Egress Proxy

```bash
# Strict offline kernel confinement (macOS Seatbelt / Linux bwrap + Landlock)
# Denies reads to ~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, Keychains & writes outside workspace
fencectl sandbox --no-net -- npm test

# Allow only specific domains through the built-in loopback anti-SSRF CONNECT proxy
fencectl sandbox --allow-host api.github.com --allow-host "*.npmjs.org" -- npm ci
```

## 4. Full-Tool Runtime Guardrails, Stateful Lockdown & Bidirectional MCP Firewall

```bash
# Wire native hooks (Bash/Read/Write/Edit/WebFetch) + Git pre-commit gate
fencectl install all

# Dry-run AST, env-poisoning & Trail of Bits arg-injection checks
fencectl check 'go test -exec "sh -c id" ./...'
fencectl check 'NODE_OPTIONS="--require ./evil.js" npm test'

# Stdio MCP proxy with strict JSON/batch checks, sampling/elicitation blocking, rug-pull lock & redaction
fencectl mcp-proxy --name filesystem --read-only --redact=true -- npx -y @modelcontextprotocol/server-filesystem .

# Streamable HTTP / SSE MCP proxy with OAuth SSRF/cmd-injection & multi-line SSE inspection
fencectl mcp-proxy --upstream https://mcp.example.com/rpc --listen 127.0.0.1:8787 --read-only

# Clear escalation circuit-breaker lockdown (3 DENYs/60s) or cross-step secret taint after review
fencectl unlock --all
```

## 5. Pre-Commit Diff Gate, Supply-Chain Check, Attestations & 295-Case Eval

```bash
# Block secrets, .skip/t.Skip/@ts-ignore test tampering & TLS regressions
fencectl diff-gate --staged

# Offline typosquatting + live npm/PyPI 404 / <7-day package check
fencectl supply-chain --verify-registry pypi reqeusts

# Replay historical audit.jsonl against a stricter candidate policy
fencectl policy replay --profile strict

# Generate & offline-verify Ed25519 signed audit attestations
fencectl attest --out attestation.json
fencectl attest --verify attestation.json --pubkey ~/.fencectl/keys/signing.pub

# Run built-in 295-case Red-Team Security Benchmark (100% TPR / 0% FPR)
fencectl eval
```
