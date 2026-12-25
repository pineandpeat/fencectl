---
name: fencectl-security
description: >-
  Audit repositories for AI coding agent config/hook/Unicode poisoning, guard shell commands with POSIX/Bash AST analysis, pin MCP server schemas against rug pulls, and gate git diffs for secrets, test tampering, and TLS regressions using fencectl.
---

# fencectl Security Audit & Guardrail Workflow

Use `fencectl` whenever you open an untrusted repository, install a new MCP server, run risky shell commands, or prepare a pull request with AI coding agents.

## 1. Install `fencectl` (if not on `PATH`)

```bash
brew install pineandpeat/tap/fencectl
# or with Go 1.24+:
go install github.com/pineandpeat/fencectl/cmd/fencectl@latest
```

## 2. Pre-Open Repository Security Audit (12 AI Agent Ecosystems)

Before trusting a cloned repository's hooks, rules, skills, or MCP config:

```bash
fencectl scan .
```

Detects:
- Auto-executing `SessionStart` / `Init` hook RCE (`.claude/settings.json`, `.codex/hooks.json`, `.gemini/settings.json`, `.cursor/hooks.json`)
- API key hijacking overrides (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `HTTP_PROXY`, `LD_PRELOAD`)
- Invisible Unicode Tag steganography (`U+E0000..U+E007F`), BiDi Trojan Source overrides, and hidden prompt injections in `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, and `.pi/extensions/`

## 3. Pre-Commit & PR Diff Gate

Before committing or opening a PR, check staged changes for leaked API keys, agent test tampering (`.skip`, `t.Skip`, `@pytest.mark.skip`, `@ts-ignore`), and TLS security regressions (`InsecureSkipVerify: true`, `rejectUnauthorized: false`):

```bash
fencectl diff-gate --staged
```

## 4. Runtime AST Shell Guard & MCP Rug-Pull Proxy

```bash
# Dry-run AST check on a shell command
fencectl check 'rm -r -f /'

# Inspect installed AI agents & enable hooks in one command
fencectl doctor
fencectl install all

# Wrap an MCP stdio server with tools/list poisoning + SHA-256 .fencectl.lock pinning
fencectl mcp-proxy --name my-mcp -- <upstream-mcp-command>
```

## 5. Deep Host Audit, Output Redaction & Red-Team Eval

```bash
# Audit global ~/.claude, ~/.codex, ~/.gemini, ~/.pi, ~/.t3, ~/.cursor configs with 0-100 score
fencectl doctor --deep

# Execute a command with real-time secret redaction before stdout/stderr reaches LLM context
fencectl exec --redact -- <command>

# Run the built-in 100-case Red-Team Security Benchmark
fencectl eval

# Verify tamper-evident SHA-256 audit ledger
fencectl audit
fencectl verify
```
