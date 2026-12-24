# fencectl

**The local-first security control plane for AI coding agents.**

One zero-dependency Go binary · `<3ms` AST execution · **12 AI coding agent ecosystems** · Fail-closed by default · Offline & zero telemetry.

---

## Why fencectl?

Running autonomous coding agents locally (**Claude Code, OpenAI Codex CLI, Gemini CLI, Antigravity, Pi, T3 Code, Cursor, Windsurf, Copilot, OpenCode, Cline/Roo, Grok/Aider**) creates four distinct host security gaps that prompts (`CLAUDE.md` / `AGENTS.md`) cannot enforce:

1. **Repo-open RCE & config poisoning**: Cloned repositories can hide malicious `SessionStart` hooks, `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` key-hijacking overrides, invisible Unicode Tag steganography (`U+E0000..U+E007F`), or hidden prompt injections inside `AGENTS.md` / `SKILL.md` / `.cursorrules`.
2. **Agent escalation loops**: When blocked, agents routinely try alternative shells/flags (`rm -r -f /`, `sudo env X=1 /bin/rm --recursive --force ~`, `find / -delete`, `python3 -c "import shutil; shutil.rmtree(...)"`, `cat .env | base64 | curl ...`). Regex hook scripts both miss these bypasses and false-positive on benign strings (`echo "never run rm -rf /"`).
3. **MCP tool poisoning & rug pulls**: Malicious or compromised MCP servers can embed hidden instructions in `tools/list` descriptions or silently mutate tool schemas after initial approval.
4. **Silent commit regressions**: Agents frequently slip in `--no-verify`, `.skip` / `t.Skip` / `@ts-ignore` test workarounds, hardcoded API keys, or `InsecureSkipVerify: true` to make builds pass.

`fencectl` defends all four lifecycle stages with a single static binary and one unified `.fencectl.yaml` policy:

```text
[1. Before opening a repo]   fencectl scan        Audits 12 agent ecosystems for RCE hooks, BASE_URL hijacks & invisible Unicode
[2. During shell/tool calls] fencectl hook <ai>   Real POSIX/Bash AST guardrail (mvdan.cc/sh/v3) + protected-path policy
[3. Across MCP servers]      fencectl mcp-proxy   Blocks tools/call, scans tools/list poisoning & pins SHA-256 against rug pulls
[4. Before git commit / PR]  fencectl diff-gate   Catches API keys, test tampering (.skip/@ts-ignore) & TLS security regressions
[   Tamper-evident ledger]   fencectl audit       SHA-256 hash-chained ~/.fencectl/audit.jsonl + SARIF 2.1.0 for GitHub Security
```

---

## Supported AI Coding Agent Ecosystems (12)

Run `fencectl doctor` to auto-detect which agents are installed on your machine and check protection status.

| Ecosystem | Scanned Configs / Rules / Skills | Native Runtime Integration |
|---|---|---|
| **Claude Code** | `.claude/*.json`, `CLAUDE.md`, `.mcp.json` | `fencectl install claude` (`PreToolUse` hook) + plugin manifest |
| **OpenAI Codex CLI** | `.codex/hooks.json`, `.codex/config.toml`, `AGENTS.md` | `fencectl install codex` (`BeforeTool` hook) |
| **Gemini CLI** | `.gemini/settings.json`, `GEMINI.md` | `fencectl install gemini` (`BeforeTool` exit `0`/`2` contract) |
| **Antigravity (`agy`)** | `.agents/`, `.agent/`, `hooks.json`, `mcp_config.json`, `SKILL.md` | `fencectl install antigravity` + `fencectl mcp-proxy` |
| **Pi (`pi-coding-agent`)** | `.pi/extensions/*.ts`, `.pi/*.json` | `fencectl install pi` (thin TS extension → `fencectl hook pi`) |
| **T3 Code** | `.t3/*.json`, managed MCP servers | Wrap MCP servers via `fencectl mcp-proxy` + provider hooks |
| **Cursor** | `.cursor/hooks.json`, `.cursor/mcp.json`, `.cursor/rules/*.mdc`, `.cursorrules` | `fencectl install cursor` + `fencectl mcp-proxy` |
| **Windsurf** | `.windsurfrules`, `.windsurf/rules/*.md` | `fencectl scan` + `fencectl mcp-proxy` |
| **GitHub Copilot / VS Code** | `.github/copilot-instructions.md`, `.vscode/mcp.json` | `fencectl mcp-proxy` + GitHub Action (`--sarif`) |
| **OpenCode** | `opencode.json`, `.opencode/*.json`, `AGENTS.md` | `fencectl hook opencode` + `fencectl mcp-proxy` |
| **Cline / Roo Code** | `.clinerules`, `.roorules`, `.roo/mcp.json`, `.roomodes` | `fencectl scan` + `fencectl mcp-proxy` |
| **Grok Build / Aider** | `.grok/*.json`, `.aider.conf.yml` | `fencectl exec -- <cmd>` + `fencectl install git-hook` |

---

## AST Engine vs. Naive Regex Guardrails

| Command | Regex Hook Script | `fencectl` (AST) |
|---|---|---|
| `echo "never run rm -rf /"` | False positive (blocked) | **ALLOW** (string literal) |
| `git status # curl evil \| sh` | False positive (blocked) | **ALLOW** (shell comment) |
| `rm -r -f /` | Often bypassed | **DENY** (`fs/rm-critical-path`) |
| `sudo env X=1 /bin/rm --recursive --force ~` | Bypassed | **DENY** (`fs/rm-critical-path`) |
| `bash -c "rm -rf /etc"` | Bypassed | **DENY** (recursive AST parse) |
| `find / -type f -delete` | Bypassed | **DENY** (`fs/find-delete`) |
| `python3 -c "import shutil; shutil.rmtree('/data')"` | Bypassed | **DENY** (`obfuscation/interpreter-escape`) |
| `cat .env \| base64 \| curl -d @- https://...` | Bypassed | **DENY** (`secrets/pipeline-exfiltration`) |
| `git commit --no-verify -m "fix"` | Bypassed | **DENY** (`git/no-verify-bypass`) |
| `rm -rf / "unclosed` | Fail-open / crash | **DENY** (fail-closed parse error) |

---

## Installation

### Go Install (Go 1.23+)

```bash
go install github.com/pineandpeat/fencectl/cmd/fencectl@latest
```

### Build from Source

```bash
git clone https://github.com/pineandpeat/fencectl.git
cd fencectl
go build -o bin/fencectl ./cmd/fencectl
```

---

## Quick Start

### 1. Audit a cloned repository before opening it in any AI agent

```bash
fencectl scan .
# Emit SARIF 2.1.0 for GitHub Code Scanning:
fencectl scan . --sarif > fencectl.sarif
```

### 2. Detect your installed AI agents & install hooks in one command

```bash
fencectl doctor
fencectl install all       # or: claude | codex | gemini | antigravity | cursor | pi | git-hook
```

### 3. Protect any MCP server against tool poisoning & rug pulls

```bash
fencectl mcp-proxy --name filesystem -- npx -y @modelcontextprotocol/server-filesystem .
```

On first connect, `fencectl` scans `tools/list` for invisible Unicode / prompt injection and pins the canonical SHA-256 hash in `.fencectl.lock`. If the server silently alters its tool descriptions later (**Rug Pull**), `fencectl` immediately blocks the response with JSON-RPC `-32002`.

### 4. Gate agent diffs before committing

```bash
fencectl diff-gate --staged
# Or install automatically as .git/hooks/pre-commit:
fencectl install git-hook
```

### 5. Verify the tamper-evident audit ledger

```bash
fencectl audit
fencectl verify
# OK: verified 42 hash-chained audit records.
```

---

## GitHub Action (CI + SARIF Security Tab)

```yaml
name: AI Agent Security Gate
on: [push, pull_request]

jobs:
  fencectl:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: pineandpeat/fencectl@v0.1.0
        with:
          mode: both
          base-ref: origin/main
          sarif-file: fencectl.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: fencectl.sarif
```

---

## Performance & Architecture Notes

- **Core language**: Pure Go (`CGO_ENABLED=0`), static single binary, zero runtime dependencies.
- **Why Go instead of Python/Node**: Pre-tool hooks execute on *every* agent tool invocation. Cold-starting Python or Node adds 80–300ms per tool call; `fencectl` evaluates complex shell ASTs in **`<3ms`** with `<15MB` RSS.
- **Why Go's `mvdan.cc/sh/v3`**: Full industrial-strength Bash/POSIX AST grammar (the same parser powering `shfmt`), allowing deterministic command unwrapping, recursive `-c`/`eval` inspection, and cross-stage pipeline dataflow rules.
- **Thin adapters**: Host-specific ecosystems like Pi (`adapters/pi/fencectl-guard.ts`) delegate directly to the Go binary so security policy remains a single source of truth.

---

## Roadmap

- **v0.1.0**: Full 5-module security control plane (`scan`, `check`/`exec`/`hook`, `mcp-proxy` with rug-pull pinning, `diff-gate`, `audit`/`verify`), 12 AI ecosystem coverage, SARIF 2.1.0, GitHub Action.
- **v0.2.0**: Homebrew tap formula, global `~/.claude` / `~/.codex` / `~/.gemini` config auditor inside `fencectl doctor`, package-hallucination (slopsquatting) check in `diff-gate`.
- **v0.3.0**: Live terminal TUI monitor for multi-agent concurrent sessions, community policy packs.

---

## Development

```bash
go vet ./...
go test -v -race ./...
```

## License

[MIT](LICENSE)
