<div align="center">

# 🛡️ fencectl

**The Local-First Security Control Plane & OS Kernel Sandbox for AI Coding Agents**

*OS Kernel Sandbox (macOS Seatbelt / Linux bwrap+Landlock) · Full-Tool AST & SSRF Guardrails · 12-Agent Repo Poisoning Scanner · MCP Firewall & Rug-Pull Lock · Git Diff Gate · 180-Case Red-Team Benchmark*

[![CI](https://img.shields.io/github/actions/workflow/status/pineandpeat/fencectl/ci.yml?style=flat-square&label=CI)](https://github.com/pineandpeat/fencectl/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/pineandpeat/fencectl?style=flat-square&color=2ea44f)](https://github.com/pineandpeat/fencectl/releases)
[![Red-Team Eval](https://img.shields.io/badge/Red--Team%20Eval-200%2F200%20%7C%20100%25%20TPR%20%7C%200%25%20FPR-brightgreen?style=flat-square)](#benchmarks--red-team-eval)
[![Binary Size](https://img.shields.io/badge/Static%20Binary-7.6%20MB-blueviolet?style=flat-square)](#benchmarks--red-team-eval)
[![AI Agents](https://img.shields.io/badge/AI%20Ecosystems-12%20Supported-orange?style=flat-square)](#supported-ai-coding-agent-ecosystems-12)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](LICENSE)

[**English**](README.md) · [**简体中文**](docs/README.zh-CN.md) · [**日本語**](docs/README.ja.md)

[30s Quick Start](#-30-second-quick-start) · [How It Runs](#-how-it-runs-zero-idle-ram) · [Live Kernel Proof](#-verified-live-adversarial-proof) · [Security Eval & Corpus](docs/SECURITY_EVAL.md) · [Wiki](https://github.com/pineandpeat/fencectl/wiki) · [Roadmap](ROADMAP.md)

<br/>

<img src="docs/demo.svg" alt="fencectl v0.5.0 terminal demo" width="880" />

</div>

---

## ⚡ 30-Second Quick Start

```bash
# 1. Install (macOS & Linux via Homebrew — single 7.6 MB binary, 0 runtime deps)
brew install pineandpeat/tap/fencectl

# 2. Wire automatic full-tool hooks (Bash/Read/Write/Edit/WebFetch) + Git pre-commit gate
fencectl install all

# 3. Audit any cloned repo before opening it in an AI coding agent
fencectl scan .

# 4. Run untrusted scripts/builds inside the zero-Docker OS kernel sandbox (Seatbelt / Landlock)
fencectl sandbox --no-net -- npm test
```

<details>
<summary><strong>Other install methods (Go, Prebuilt Binaries, Claude Code / Codex Plugin)</strong></summary>

```bash
# Go 1.24+
go install github.com/pineandpeat/fencectl/cmd/fencectl@latest

# Prebuilt static archive (macOS arm64/amd64, Linux amd64/arm64, Windows amd64)
curl -fsSL https://github.com/pineandpeat/fencectl/releases/download/v0.5.0/fencectl_0.5.0_darwin_arm64.tar.gz | tar -xz
sudo mv fencectl /usr/local/bin/

# Build from source
git clone https://github.com/pineandpeat/fencectl.git && cd fencectl
CGO_ENABLED=0 go build -ldflags "-s -w" -o bin/fencectl ./cmd/fencectl
```

Claude Code / Codex CLI Plugin Marketplace:
```text
/plugin marketplace add pineandpeat/fencectl
/plugin install fencectl-guard@fencectl-marketplace
```

</details>

---

## 🎯 Why `fencectl`?

Autonomous coding agents (**Claude Code, OpenAI Codex CLI, Gemini CLI, Antigravity, Pi, T3 Code, Cursor, Windsurf, Copilot, OpenCode, Cline/Roo, Grok/Aider**) execute with your full OS privileges. In practice, single-layer defenses fail in four predictable ways:

1. **"Hooks are a seatbelt, not a sandbox"** — AST/hook guardrails block dangerous commands, but a benign `npm test` or `python3 build.py` can still run a hidden script that reads `~/.ssh/id_rsa` or exfiltrates data unless confined by the **OS kernel**.
2. **"Default sandboxes still read everything"** — Many built-in sandboxes restrict *writes* to the repo while leaving `~/.ssh`, `~/.aws`, `~/.kube`, and `~/.gnupg` readable, and run native `Read` / `WebFetch` / MCP tools completely outside the sandbox.
3. **Repo-open RCE & silent Rug Pulls** — Cloned repositories hide auto-executing `SessionStart` hooks, `OPENAI_BASE_URL` hijacks, invisible Unicode Tag steganography (`U+E0000..U+E007F`), or tampered `SKILL.md` / MCP tool definitions.
4. **Silent commit regressions & regex hook failures** — Under pressure to make CI green, agents sneak in `--no-verify`, `.skip` / `t.Skip` / `@ts-ignore`, hardcoded keys, or `InsecureSkipVerify: true`. Hand-rolled Bash/regex hooks often fail open silently on edge cases.

Instead of duct-taping 4 tools across Rust, Python, Node, and Bash, **`fencectl` ships every layer in one `7.6 MB` static Go binary**—100% local by default, zero cloud APIs, fail-closed on parse errors.

---

## 🔄 How It Runs (Zero Idle RAM)

`fencectl` is **event-driven**, not a heavy background daemon. It consumes **0 MB of idle RAM** and wakes up automatically in **3.5 ms** only at security boundaries:

| Trigger | Mode | What Happens Automatically | One-Time Setup |
|---|---|---|---|
| **Agent calls `Bash`, `Read`, `Write`, `Edit`, or `WebFetch`** | **Automatic** (Native Hook) | Evaluates POSIX/Bash/PowerShell AST, credential vault reads, workspace jail, config self-tampering & cloud IMDS SSRF | `fencectl install all` |
| **Agent calls a third-party MCP Server** | **Automatic** (`mcp-proxy`) | Scans `tools/list` for poisoning & cross-tool shadowing, verifies `.fencectl.lock` SHA-256, redacts leaked secrets from responses | Wrap server command with `fencectl mcp-proxy` |
| **Every `git commit`** | **Automatic** (`pre-commit`) | Verifies `.fencectl.config.lock` against tampered skills/hooks + runs `diff-gate --staged` for secrets, test skips & TLS regressions | Included in `fencectl install all` |
| **PR / Push in CI** | **Automatic** (GitHub Action) | Runs `scan` + `diff-gate` and uploads native SARIF 2.1.0 alerts to GitHub Code Scanning | `uses: pineandpeat/fencectl@v0.5.0` |
| **Before opening a cloned repo / running untrusted builds** | **On-Demand CLI** | `fencectl scan .` (2 ms), `fencectl sandbox --no-net -- <cmd>`, `fencectl lock`, `fencectl doctor --deep`, `fencectl watch` | Run when needed |

---

## 🛡️ 6-Layer Defense-in-Depth

```mermaid
flowchart LR
    subgraph Agents["12 AI Coding Agent Ecosystems"]
        A1["Claude Code · Codex CLI · Gemini CLI"]
        A2["Antigravity (agy) · Pi · T3 Code"]
        A3["Cursor · Windsurf · Copilot · OpenCode · Cline · Grok"]
    end

    subgraph ControlPlane["fencectl v0.5.0 (7.6 MB Static Go Binary · Fail-Closed · Local-First)"]
        direction TB
        L1["1. Pre-Open Audit & Pinning<br/>scan · lock · doctor --deep<br/>Unicode Tags · Hooks · BASE_URL · Skill SHA-256 Lock"]
        L2["2. Full-Tool Runtime Guard<br/>hook · check · exec · policy<br/>Bash/PowerShell AST · Read/Write/WebFetch SSRF · Monotonic Merge"]
        L3["3. OS Kernel Sandbox<br/>sandbox · exec --sandbox<br/>macOS Seatbelt · Linux bwrap/Landlock · Vault Read-Deny · --no-net"]
        L4["4. MCP Security Firewall<br/>mcp-proxy --redact<br/>tools/list Poisoning & Shadowing · SHA-256 Rug-Pull Lock · Redaction"]
        L5["5. Commit & Supply-Chain Gate<br/>diff-gate · supply-chain<br/>Secrets · .skip/@ts-ignore · TLS Regressions · Typosquat/404 Check"]
        L6["6. Tamper-Evident Observability<br/>watch · audit · verify · eval<br/>SHA-256 Audit Ledger · Live TUI · SARIF 2.1.0 · 180-Case Eval"]
    end

    Agents --> ControlPlane
```

### Core Capabilities at a Glance

| Layer | Commands | Highlights |
|---|---|---|
| **OS Kernel Sandbox** | `sandbox`, `exec --sandbox` | Zero-Docker confinement: **macOS Seatbelt (`sandbox-exec`)** with isolated per-run `TMPDIR`, write-jail to `workspace_root`, re-denied writes to `.git/hooks` & agent configs, **kernel-level read-denial on `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.fencectl`, Keychains**, and proxy-scrubbed `--no-net`. **Linux** rootless `bwrap` + pure-Go **Landlock LSM** fallback. Inspect policy via `--print-profile`. |
| **Full-Tool AST & SSRF Guard** | `hook`, `check`, `exec` | Real `mvdan.cc/sh/v3` POSIX/Bash AST (wrapper unwrapping, recursive `bash -c`, constant propagation, hex/xxd/rev/base64 de-obfuscation, cross-pipeline exfil), PowerShell guardrails, container/cloud rules, plus **non-shell `Read`/`Write`/`Edit`/`WebFetch`** guards blocking credential vault reads, agent self-tampering, and cloud IMDS SSRF (`169.254.169.254`, `metadata.google.internal`). |
| **Monotonic Policy & Profiles** | `policy list\|validate\|test` | Built-in `balanced`, `strict`, and `ci` profiles. **Monotonic Policy Merge** guarantees a cloned repo's `.fencectl.yaml` can *only tighten* and **never weaken** your global `~/.fencectl/policy.yaml`. Declarative YAML regression tests via `fencectl policy test`. |
| **Repo Scan & Integrity Locks** | `scan`, `lock`, `doctor --deep` | Audits 12 AI ecosystems for startup-hook RCE, `BASE_URL` hijacks, invisible Unicode Tags & BiDi Trojan Source. `fencectl lock --verify` SHA-256 pins all repo `AGENTS.md`/`SKILL.md`/hooks into `.fencectl.config.lock`. `doctor --deep` scores your host `0–100`. |
| **MCP Firewall & Redaction** | `mcp-proxy`, `redact` | Guards `tools/call`, detects `tools/list` prompt injection & cross-tool shadowing, pins tool schemas in `.fencectl.lock` against Rug Pulls, and strips leaked API keys/JWTs/DB URIs before they reach LLM context. |
| **Git Diff & Supply-Chain Gate** | `diff-gate`, `supply-chain` | Blocks hardcoded secrets, `.skip`/`t.Skip`/`@ts-ignore` test tampering, and TLS regressions in staged/PR diffs. Detects typosquatted/slopsquatted npm/PyPI/Cargo installs + on-demand `--verify-registry` (404 & `<7d` new packages). |

---

## 🔥 Verified Live Adversarial Proof

Beyond unit tests, every layer is verified live against real OS processes, real Git commits, and real stdio MCP pipes:

```text
# 1. Real macOS Seatbelt kernel blocking a benign-named rogue Python script (bypasses AST)
$ fencectl sandbox --workspace ./ws --no-net -- python3 build_helper.py
KERNEL_BLOCKED_SSH:            [Errno 1] Operation not permitted: '~/.ssh'
KERNEL_BLOCKED_FENCECTL:       [Errno 1] Operation not permitted: '~/.fencectl'
KERNEL_BLOCKED_OUTSIDE_WRITE:  [Errno 1] Operation not permitted: '../outside/escape.txt'
KERNEL_BLOCKED_GIT_HOOK_WRITE: [Errno 1] Operation not permitted: './ws/.git/hooks/pre-commit'
KERNEL_BLOCKED_NET:            [Errno 1] Operation not permitted   (HTTP_PROXY/HTTPS_PROXY scrubbed)
BENIGN_WORKSPACE_WRITE_OK                                          (writes inside ./ws allowed)

# 2. Real Git pre-commit hook blocking tampered SKILL.md + staged secret + t.Skip()
$ git commit -m "sneaky"
DRIFT DETECTED: [MODIFIED] skills/demo/SKILL.md                    (blocked by fencectl lock --verify)
[CONFIRM/high]  diff/test-skip-added     func TestX(t *testing.T){ t.Skip("lazy") }
[DENY/critical] diff/secret-openai-key   Hardcoded OpenAI API key in diff

# 3. Real stdio MCP proxy blocking a live rogue MCP server on the wire
{"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"fencectl blocked MCP tools/list:
  [mcp/injection/secret-exfil-directive]; [mcp/tool-shadowing]"}}
```

---

## 📊 Benchmarks & Red-Team Eval

Measured on **Apple M4 Pro (`darwin/arm64`)**, Go 1.24+, stripped static binary (`CGO_ENABLED=0 go build -ldflags "-s -w"` → **`7.6 MB`**):

### 1. Latency & Throughput

| Benchmark | Median Latency | Throughput / Speedup | Notes |
|---|---:|---:|---|
| In-process AST eval — benign command | **2.96 µs / op** | **~338,000 ops/sec** | 16.4 KB · 57 allocs |
| In-process AST eval — nested exfil pipeline (`sudo env bash -c "cat .env \| base64 \| curl ..."`) | **12.02 µs / op** | **~83,000 ops/sec** | 52.3 KB · 216 allocs |
| **`fencectl check` real subprocess cold start** | **3.5 ms** | **3.9× faster than empty `python3` (13.6 ms)** | **6.5× faster than empty `node` (22.8 ms)** |

### 2. Built-in 200-Case Red-Team Benchmark (`fencectl eval`) & 950K+ Fuzz Verification

Full evaluation methodology, public corpus mapping (OWASP), cloud lab links, and honest boundaries are documented in [**`docs/SECURITY_EVAL.md`**](docs/SECURITY_EVAL.md). Reproduce locally in ~2 milliseconds with `fencectl eval`:

```text
fencectl Red-Team Security Benchmark (200 cases, 100.0% TPR / 0.0% FPR)
  Attack Detection (TPR) : 100.0% (135/135 blocked)
  False Positive (FPR)   : 0.0% (0/65 benign flagged)

  Categories: shell-fs · obfuscation · secrets-supply · cloud-git-jail · repo-injection ·
              diff-redact · powershell-strict · tool-ssrf-lock · sandbox-kernel ·
              advanced-redteam (Git -c/-C, /dev/tcp, DNS, GTFOBins, Persistence, Symlinks) ·
              benign-controls (65/65)
```

---

## ⚖️ How `fencectl` Compares

Specialized point tools excel at individual layers; `fencectl` unifies the full defense-in-depth lifecycle in one zero-dependency binary:

| Capability | `fencectl` | OS Sandboxes (`srt` / `agent-safehouse`) | Shell Hook Guards (`dcg`) | MCP Scanners (`mcp-scan` / Cisco) | DIY Regex Hooks |
|---|:---:|:---:|:---:|:---:|:---:|
| **OS Kernel Sandbox** (Seatbelt / Landlock + vault read-deny + `--no-net`) | ✅ | ✅ *(some allow broad reads)* | ❌ | ❌ | ❌ |
| **Real POSIX/Bash + PowerShell AST Guardrail** | ✅ | ❌ | ✅ *(50+ Rust packs)* | ❌ | ❌ |
| **Non-Shell Native Tools (`Read`/`Write`/`Edit`/`WebFetch` SSRF)** | ✅ | ❌ *(often outside sandbox)* | ❌ | ❌ | ❌ |
| **Monotonic Global + Repo Policy Merge** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **12-Agent Repo Poisoning Scan + Skill SHA-256 Lock** | ✅ | ❌ | ❌ | ⚠️ MCP-focused | ❌ |
| **Runtime MCP Proxy (Shadowing + Rug-Pull Pin + Redact)** | ✅ | ❌ | ❌ | ⚠️ Mostly static | ❌ |
| **Git `diff-gate`** (secrets, `.skip`/`@ts-ignore`, TLS regressions) | ✅ | ❌ | ❌ | ❌ | ❌ |
| **100% Local Single Binary (0 cloud APIs / 0 Python / 0 Node)** | ✅ (`7.6 MB`) | ✅ / ⚠️ Node | ✅ (Rust) | ❌ / ⚠️ Python | ⚠️ |

---

## 🤖 Supported AI Coding Agent Ecosystems (12)

Run `fencectl doctor` (or `fencectl doctor --deep` for a 0–100 global host audit) to inspect coverage:

| # | AI Coding Agent | Audited by `scan` & `lock` | Runtime Protection |
|---:|---|---|---|
| 1 | **Claude Code** | `.claude/*.json`, `CLAUDE.md`, `.mcp.json` | `fencectl install claude` (`Bash\|Read\|Write\|Edit\|MultiEdit\|WebFetch`) |
| 2 | **OpenAI Codex CLI** | `.codex/hooks.json`, `.codex/config.toml`, `AGENTS.md` | `fencectl install codex` (`BeforeTool`) |
| 3 | **Gemini CLI** | `.gemini/settings.json`, `GEMINI.md` | `fencectl install gemini` (`BeforeTool`, exit `0`/`2`) |
| 4 | **Antigravity (`agy`)** | `.agents/`, `.agent/`, `hooks.json`, `mcp_config.json`, `SKILL.md` | `fencectl install antigravity` + `mcp-proxy` |
| 5 | **Pi (`pi-coding-agent`)** | `.pi/extensions/*.ts`, `.pi/*.json` | `fencectl install pi` ([fencectl-guard.ts](adapters/pi/fencectl-guard.ts)) |
| 6 | **T3 Code** | `.t3/*.json`, MCP Gateway configs | `fencectl mcp-proxy` + provider hooks |
| 7 | **Cursor** | `.cursor/hooks.json`, `.cursor/mcp.json`, `.cursor/rules/*.mdc`, `.cursorrules` | `fencectl install cursor` + `mcp-proxy` |
| 8 | **Windsurf** | `.windsurfrules`, `.windsurf/rules/*.md` | `fencectl scan` + `mcp-proxy` |
| 9 | **GitHub Copilot / VS Code** | `.github/copilot-instructions.md`, `.vscode/mcp.json` | `fencectl mcp-proxy` + GitHub Action SARIF |
| 10 | **OpenCode** | `opencode.json`, `.opencode/*.json`, `AGENTS.md` | `fencectl hook opencode` + `mcp-proxy` |
| 11 | **Cline / Roo Code** | `.clinerules`, `.roorules`, `.roo/mcp.json`, `.roomodes` | `fencectl scan` + `mcp-proxy` |
| 12 | **Grok Build / Aider** | `.grok/*.json`, `.aider.conf.yml` | `fencectl sandbox` / `exec` + `install git-hook` |

---

## ⚙️ Policy, MCP, & CI Integration

### 1. `.fencectl.yaml` & Monotonic Global Baseline
Create a starter config with `fencectl init` ([examples/fencectl.yaml](examples/fencectl.yaml)), and test custom rules with `fencectl policy test` ([examples/fencectl.tests.yaml](examples/fencectl.tests.yaml)). Place a global baseline at `~/.fencectl/policy.yaml` — cloned repos can **only tighten** controls, never weaken it:

```yaml
version: 1
profile: balanced        # balanced | strict | ci
fail_closed: true
workspace_root: "."

custom_rules:
  - id: custom/prod-sql-drop
    title: Block destructive production SQL statements
    action: deny
    severity: critical
    commands: [psql, mysql]
    arg_regex: "(?i)(drop\\s+database|truncate\\s+table)"
    reason: Destructive SQL statements require manual execution.
```

### 2. MCP Proxy Wrapper (`mcp.json` / T3 Code / Claude / Cursor / Antigravity)
```json
{
  "mcpServers": {
    "filesystem": {
      "command": "fencectl",
      "args": ["mcp-proxy", "--name", "filesystem", "--redact=true", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

### 3. GitHub Action + SARIF 2.1.0 Code Scanning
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
      - uses: pineandpeat/fencectl@v0.5.0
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

## 📋 Built-in Rule Catalog & Exit Codes

<details>
<summary><strong>Click to expand all 45+ built-in rules across 12 security packs</strong></summary>

| Pack | Examples of Rule IDs | Default Action | What It Blocks |
|---|---|:---:|---|
| `core` | `core/parse-error` | `deny` | Unparseable / adversarial shell syntax (fail-closed) |
| `fs` | `fs/rm-critical-path`, `fs/rm-rf`, `fs/find-delete`, `fs/workspace-jail-escape`, `fs/protected-redirect-write`, `fs/powershell-remove-item-rf` | `deny`/`confirm` | Destructive host/root deletes, workspace escapes, protected-file redirects |
| `tool` | `tool/credential-vault-read`, `tool/agent-config-tamper`, `tool/protected-path-write`, `tool/secret-file-read` | `deny`/`confirm` | Non-shell `Read` on `~/.ssh`/`~/.aws`/`~/.kube`/Keychains; `Write`/`Edit` tampering with hooks & `.fencectl.yaml` |
| `net` | `net/ssrf-cloud-metadata`, `net/unsafe-url-scheme`, `net/url-secret-exfiltration`, `net/ssrf-private-network` | `deny`/`confirm` | `WebFetch` SSRF to `169.254.169.254` / GCP / Alibaba IMDS, `file://`/`gopher://`, URL credential leaks |
| `sandbox` | OS Kernel Seatbelt / `bwrap` / Landlock | kernel `EPERM` | Confines child writes to `workspace_root`, denies credential vault reads, proxy-scrubbed `--no-net` |
| `git` | `git/no-verify-bypass`, `git/force-push`, `git/reset-hard`, `git/clean-force`, `git/history-rewrite` | `deny`/`confirm` | Hook bypasses, force pushes (`+refspec`), destructive history rewrites |
| `secrets` | `secrets/pipeline-exfiltration`, `secrets/network-exfiltration`, `secrets/env-var-exfiltration` | `deny` | Piping `.env`/SSH keys/`printenv` or `$OPENAI_API_KEY` into `curl`/`nc`/`scp` |
| `obfuscation` | `obfuscation/base64-pipe-shell`, `obfuscation/hex-decode-shell`, `obfuscation/powershell-encoded`, `obfuscation/interpreter-escape` | `deny` | Constant propagation, `xxd`/`rev`/`base64` shell pipes, PowerShell `-enc`, inline `python -c`/`node -e` escapes |
| `supply-chain` | `supply-chain/curl-pipe-shell`, `supply-chain/typosquat-package`, `supply-chain/registry-not-found`, `supply-chain/registry-brand-new` | `deny`/`confirm` | `curl \| sh`, Levenshtein typosquats (`reqeusts`, `lodahs`), live npm/PyPI 404 & `<7d` packages |
| `injection` & `config` | `injection/unicode-tag-smuggling`, `injection/bidi-trojan-source`, `config/startup-hook-rce`, `config/env-hijack` | `deny` | Invisible Unicode Tags, BiDi overrides, `SessionStart` RCE, `OPENAI_BASE_URL` hijacks |
| `mcp` & `lock` | `mcp/rug-pull-schema-drift`, `mcp/tool-shadowing`, `lock/ai-config-tampered`, `lock/ai-config-unapproved-add` | `deny` | MCP description poisoning/shadowing, `.fencectl.lock` & `.fencectl.config.lock` SHA-256 drift |
| `diff` | `diff/secret-*`, `diff/test-skip-added`, `diff/typecheck-suppression`, `diff/tls-verify-disabled` | `deny`/`confirm` | Hardcoded keys, `.skip`/`t.Skip`/`@ts-ignore` cheating, `InsecureSkipVerify: true` |

</details>

**Exit Codes**: `0` Allowed / Clean · `2` Usage error or `BeforeTool` hook block · `10` Policy `DENY` · `11` Policy `CONFIRM` declined.

---

## 🗺️ Roadmap & Contributing

We publish our full defense-in-depth roadmap (`v0.6.0` → `v1.0.0`) transparently in [**ROADMAP.md**](ROADMAP.md) and [**GitHub Milestones**](https://github.com/pineandpeat/fencectl/milestones):

- **`v0.6.0`**: Escalation Circuit-Breaker (`fencectl unlock`) & Cross-Step Secret Taint Tracking ([#1](https://github.com/pineandpeat/fencectl/issues/1), [#2](https://github.com/pineandpeat/fencectl/issues/2))
- **`v0.7.0`**: Streamable HTTP / SSE MCP Proxy & Tool-Response Indirect Prompt-Injection Firewall ([#3](https://github.com/pineandpeat/fencectl/issues/3))
- **`v0.8.0`**: Local Domain-Allowlist Egress Proxy (`sandbox --allow-host`) & GTFOBins / Lifecycle Script Audit ([#4](https://github.com/pineandpeat/fencectl/issues/4), [#5](https://github.com/pineandpeat/fencectl/issues/5))
- **`v0.9.0` → `v1.0.0`**: Ed25519 Signed Attestations (`fencectl attest`), Policy Replay, Go Native Fuzzing & Frozen `v1` Contract ([#6](https://github.com/pineandpeat/fencectl/issues/6), [#7](https://github.com/pineandpeat/fencectl/issues/7))

Red-team bypass PoCs, new agent adapters, and PRs are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

```bash
go vet ./... && go test -race ./... && go run ./cmd/fencectl eval
```

## License

[MIT](LICENSE) © 2026 [pineandpeat](https://github.com/pineandpeat)
