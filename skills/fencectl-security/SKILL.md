---
name: fencectl-security
description: >-
  Local-first 7-layer security control plane & OS kernel sandbox for 12 AI coding agent ecosystems: scan repos/CI for poisoning (.git/config, package.json, GHA Clinejection, Unicode/Glassworm/ANSI), guard Bash/PowerShell/Read/Write/Edit/WebFetch calls, confine untrusted commands in Seatbelt/Landlock + anti-SSRF egress allowlist, proxy stdio & HTTP/SSE MCP servers against tool/response injection & rug pulls, gate git diffs, and emit Ed25519 signed audit attestations.
---

# fencectl v1.3.1 — Security Audit, Sandbox, Zero-Secret Broker & Guardrail Workflow

Use `fencectl` (single static Go binary, 0 cloud dependencies, fail-closed) whenever you open an untrusted repository, connect an MCP server, run untrusted builds/scripts, isolate subagents by role, or prepare a pull request with AI coding agents.

## 1. Install `fencectl`

```bash
brew install pineandpeat/tap/fencectl
# or Go 1.24+:
go install github.com/pineandpeat/fencectl/cmd/fencectl@v1.3.1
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

## 3. Cross-Platform OS Kernel Sandbox & Zero-Secret Broker

```bash
# Strict offline kernel confinement (macOS Seatbelt / Linux bwrap+Landlock+seccomp-bpf / Windows Job Object)
fencectl sandbox --no-net -- npm test

# Store a domain-bound secret in the local AES-256-GCM vault & run with Zero-Secret Broker
fencectl secret set github --env GITHUB_TOKEN --host api.github.com --value-stdin <<< "$GH_TOKEN"
fencectl sandbox --secret-broker --allow-host "*.npmjs.org" -- npm ci
```

## 4. Full-Tool Guardrails, Multi-Agent Roles, Shadow Mode & Sandboxed MCP Firewall

```bash
# Wire global (~/) or per-project hooks with optional --shadow observe mode & lossless git-hook chaining
fencectl install all --global --shadow
fencectl doctor --verify

# Least-privilege multi-agent subagent roles (`readonly`, `reviewer`, `coder`) & observe-only `--shadow`
fencectl hook claude --role reviewer
fencectl hook codex --shadow

# Confine untrusted local stdio MCP servers inside OS kernel sandbox + bidirectional protocol firewall
fencectl mcp-proxy --sandbox --no-net --role readonly --name filesystem -- npx -y @modelcontextprotocol/server-filesystem .

# Streamable HTTP / SSE MCP proxy with OAuth SSRF/cmd-injection & multi-line SSE inspection
fencectl mcp-proxy --upstream https://mcp.example.com/rpc --listen 127.0.0.1:8787 --read-only

# Clear escalation circuit-breaker lockdown (3 DENYs/60s) or cross-step secret taint after review
fencectl unlock --all
```

## 5. Pre-Commit Diff Gate, Supply-Chain Check, Attestations & 345-Case Eval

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

# Run built-in 345-case Red-Team Security Benchmark (100% TPR / 0% FPR)
fencectl eval
```
