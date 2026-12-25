<div align="center">

# 🛡️ fencectl

**The Local-First Security Control Plane & OS Kernel Sandbox for AI Coding Agents**

*OS Kernel Sandbox (macOS Seatbelt · Linux bwrap/Landlock+seccomp-bpf) · Windows Process Containment (Win32 Job Object) · Zero-Secret Credential Broker · Sandboxed MCP Firewall · Policy Roles · 12-Agent Repo/CI Scanner · Ed25519 Attestations · 345-Case Built-in Eval*

[![CI](https://img.shields.io/github/actions/workflow/status/pineandpeat/fencectl/ci.yml?style=flat-square&label=CI)](https://github.com/pineandpeat/fencectl/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/pineandpeat/fencectl?style=flat-square&color=2ea44f)](https://github.com/pineandpeat/fencectl/releases)
[![Red-Team Eval](https://img.shields.io/badge/Built--in%20Eval-345%2F345%20%7C%20100%25%20TPR%20%7C%200%25%20FPR-brightgreen?style=flat-square)](#benchmarks--red-team-eval)
[![Binary Size](https://img.shields.io/badge/Static%20Binary-8.3%20MB-blueviolet?style=flat-square)](#benchmarks--red-team-eval)
[![AI Agents](https://img.shields.io/badge/AI%20Ecosystems-12%20Supported-orange?style=flat-square)](#supported-ai-coding-agent-ecosystems-12)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](LICENSE)

[**English**](README.md) · [**简体中文**](docs/README.zh-CN.md) · [**日本語**](docs/README.ja.md)

[30s Quick Start](#-30-second-quick-start) · [How It Runs](#-how-it-runs-zero-idle-ram) · [Threat Model](docs/THREAT_MODEL.md) · [Security Eval & Corpus](docs/SECURITY_EVAL.md) · [Wiki](https://github.com/pineandpeat/fencectl/wiki) · [Roadmap](ROADMAP.md)

<br/>

<img src="docs/demo.svg" alt="fencectl v1.0.0 terminal demo" width="880" />

</div>

---

## ⚡ 30-Second Quick Start

```bash
# 1. Install (macOS & Linux via Homebrew — single 8.3 MB static binary, 0 runtime deps)
brew install pineandpeat/tap/fencectl

# 2. Wire automatic full-tool hooks globally (~/.) or per-project (add --shadow to observe first, verify via doctor --verify)
fencectl install all --global --shadow
fencectl doctor --verify

# 3. Audit any cloned repo (secrets in CLAUDE.md/.mcp.json, .git/config, package.json, GHA workflows)
fencectl scan .

# 4. Run untrusted scripts inside the zero-Docker OS kernel sandbox + Zero-Secret Broker
fencectl secret set github --env GITHUB_TOKEN --host api.github.com --value-stdin <<< "$GH_TOKEN"
fencectl sandbox --secret-broker --allow-host "*.npmjs.org" -- npm test

# 5. Confine untrusted local stdio MCP servers inside Seatbelt / bwrap+Landlock+seccomp / Windows Job
fencectl mcp-proxy --sandbox --no-net --read-only -- npx -y @modelcontextprotocol/server-filesystem .
```

<details>
<summary><strong>Other install methods (Go, Prebuilt Binaries, Claude Code / Codex Plugin)</strong></summary>

```bash
# Go 1.24+
go install github.com/pineandpeat/fencectl/cmd/fencectl@latest

# Prebuilt static archive (macOS arm64/amd64, Linux amd64/arm64, Windows amd64)
curl -fsSL https://github.com/pineandpeat/fencectl/releases/download/v1.3.1/fencectl_1.3.1_darwin_arm64.tar.gz | tar -xz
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

Instead of duct-taping 4 tools across Rust, Python, Node, and Bash, **`fencectl` v1.3.1 ships all 7 defense layers + Zero-Secret Broker + tiered OS/process confinement + policy roles in one static Go binary**—100% local by default, zero cloud APIs, default secret redaction in audit logs, and fail-closed on parse errors.

---

## 🔄 How It Runs (Zero Idle RAM)

`fencectl` is **event-driven**, not a heavy background daemon. It consumes **0 MB of idle RAM** and wakes up automatically in **3.5 ms** only at security boundaries:

| Trigger | Mode | What Happens Automatically | One-Time Setup |
|---|---|---|---|
| **Agent calls `Bash`, `Read`, `Write`, `Edit`, or `WebFetch`** | **Automatic** (Native Hook) | Evaluates POSIX/Bash/PowerShell AST, credential vault reads, workspace jail, config self-tampering & cloud IMDS SSRF | `fencectl install all` |
| **Agent calls a third-party MCP Server** | **Automatic** (`mcp-proxy`) | Scans `tools/list` for poisoning & cross-tool shadowing, verifies `.fencectl.lock` SHA-256, redacts leaked secrets from responses | Wrap server command with `fencectl mcp-proxy` |
| **Every `git commit`** | **Automatic** (`pre-commit`) | Verifies `.fencectl.config.lock` against tampered skills/hooks + runs `diff-gate --staged` for secrets, test skips & TLS regressions | Included in `fencectl install all` |
| **PR / Push in CI** | **Automatic** (GitHub Action) | Runs `scan` + `diff-gate` and uploads native SARIF 2.1.0 alerts to GitHub Code Scanning | `uses: pineandpeat/fencectl@v1.0.0` |
| **Before opening a cloned repo / running untrusted builds** | **On-Demand CLI** | `fencectl scan .` (2 ms), `fencectl sandbox --no-net -- <cmd>`, `fencectl lock`, `fencectl doctor --deep`, `fencectl watch` | Run when needed |

---

## 🛡️ 7-Layer Defense-in-Depth & Enforcement Tiers (`v1.3.1`)

`fencectl` explicitly distinguishes **OS kernel enforcement** from **process lifecycle containment** and **application-layer policy guards** so security boundaries are never overstated:

| Enforcement Tier | Mechanisms | What It Enforces | Honest Boundary |
|---|---|---|---|
| **Tier 1 — OS Kernel Mandatory Confinement** | **macOS Seatbelt (`sandbox-exec`)**, **Linux rootless `bwrap`**, **Linux Landlock LSM + pure-Go `seccomp-bpf`** | Kernel-enforced write jail to `workspace_root`, credential vault read-denial (`~/.ssh`, `~/.aws`, `~/.kube`, `~/.fencectl`), `--no-net` network blocking, 16 high-risk Linux syscall denials (`EPERM`) | Unprivileged; does not stop host-kernel 0-days or root attackers |
| **Tier 2 — Process Lifecycle & Proxy Boundary** | **Windows Win32 Job Object (`windows-jobobject`)**, **`EgressProxy` (`--allow-host`)**, **Zero-Secret Broker (`--secret-broker`)** | `KILL_ON_JOB_CLOSE` (no orphan descendants), 64-process fork-bomb cap, clipboard/UI restrictions, domain-bound credential swapping & response scrubbing | Win32 Job Object does **not** enforce per-path kernel file ACLs or WFP raw-socket blocks on Windows; file/network guardrails rely on Tier 3 + proxy env |
| **Tier 3 — Application-Layer Hooks, MCP Firewall & Policy Roles** | `hook` (Claude/Codex `PreToolUse` + `apply_patch`), `mcp-proxy`, `--role readonly\|reviewer\|coder`, `scan`, `diff-gate`, `lock` | Deterministic AST/tool-arg evaluation, least-privilege agent role rules, protocol inspection, secret-redacted SHA-256 audit ledger | Enforces calls routed through hooks/proxy/CLI; requires agent hook enablement & trust (e.g. Codex `/hooks`) |

```mermaid
flowchart LR
    subgraph Agents["12 AI Coding Agent Ecosystems"]
        A1["Claude Code · Codex CLI · Gemini CLI"]
        A2["Antigravity (agy) · Pi · T3 Code"]
        A3["Cursor · Windsurf · Copilot · OpenCode · Cline · Grok"]
    end

    subgraph ControlPlane["fencectl v1.0.0 (8.3 MB Static Go Binary · Fail-Closed · Local-First)"]
        direction TB
        L1["1. Pre-Open Repo & CI Audit<br/>scan · lock · doctor --deep<br/>Unicode/Glassworm/ANSI · .git/config · package.json · GHA Clinejection · Skill Lock"]
        L2["2. Full-Tool AST, Env & Arg-Injection Guard<br/>hook · check · exec · policy<br/>Bash/PowerShell AST · LD_PRELOAD/NODE_OPTIONS · go test -exec/rg --pre · DuneSlide/CBSE/SSRF"]
        L3["3. OS Kernel Sandbox & Anti-SSRF Egress Proxy<br/>sandbox · exec --sandbox --allow-host<br/>macOS Seatbelt · Linux bwrap/Landlock · Vault Read-Deny · --no-net · Domain Allowlist"]
        L4["4. Stateful Cross-Step Defense<br/>unlock · watch<br/>Escalation Circuit-Breaker (3 DENYs/60s) · Secret Taint Tracking · Blast-Radius Burst Guard"]
        L5["5. Bidirectional MCP Firewall (Stdio + HTTP/SSE)<br/>mcp-proxy --upstream --read-only --redact<br/>Strict JSON/SSE · sampling/elicitation Block · OAuth SSRF · CamoLeak/Response Injection · Rug-Pull Lock"]
        L6["6. Commit & Supply-Chain Gate<br/>diff-gate · supply-chain · redact<br/>Secrets · .skip/@ts-ignore · TLS Regressions · Typosquat/404 Registry Check"]
        L7["7. Cryptographic Audit & Governance<br/>audit · verify · attest --pubkey · policy replay · eval<br/>O(1) SHA-256 Ledger · Ed25519 Signed Attestations · SARIF 2.1.0 · 295-Case Eval"]
    end

    Agents --> ControlPlane
```

### Core Capabilities at a Glance

| Layer | Commands | Highlights |
|---|---|---|
| **OS Kernel Sandbox, Process Containment & Zero-Secret Broker** | `sandbox`, `secret`, `exec --sandbox` | **Tier 1 OS kernel confinement** on macOS (Seatbelt) & Linux (`bwrap` / Landlock LSM + pure-Go `seccomp-bpf` blocking 16 host-escape syscalls); **Tier 2 process lifecycle containment** on Windows (Win32 Job Object `KILL_ON_JOB_CLOSE`, fork-bomb & clipboard/UI limits); plus `--no-net`, `--allow-host` anti-SSRF proxy, and **Zero-Secret Broker** (`--secret-broker` + AES-256-GCM vault). |
| **Full-Tool AST, Env, Policy Roles & CVE-2026 Guard** | `hook`, `check`, `exec` | Real `mvdan.cc/sh/v3` POSIX/Bash AST (constant propagation, ANSI-C, Trail of Bits allowlist bypasses: `go test -exec`, `rg --pre`, `find -exec`, `git -c`, `npm --script-shell`, env-var poisoning), PowerShell, non-shell `Read`/`Write`/`Edit`/`WebFetch` & Codex `apply_patch` (`EvalSymlinks`, DuneSlide `cwd`, `dangerouslyDisableSandbox` `CVE-2026-42074`, `\x00` null-byte host smuggling, CBSE confirmations), **application-layer roles (`--role readonly\|reviewer\|coder`)**, and `--shadow` observe mode. |
| **Stateful Cross-Step Defense** | `unlock`, `watch` | Atomic cross-process `Flock` state store: **Escalation Circuit-Breaker** (auto-lockdown after 3 DENYs in 60s), **Cross-Step Secret Taint Tracking** (secret read blocks subsequent network/MCP egress), and **Blast-Radius Write Burst Limiter**, with live `[LOCKDOWN]`/`[TAINTED]` banners in `fencectl watch`. |
| **Monotonic Policy & Replay** | `policy list\|validate\|test\|replay` | Frozen `apiVersion: fencectl/v1` schema, `balanced`/`strict`/`ci` profiles, **Monotonic Policy Merge** (repo `.fencectl.yaml` can *only tighten* `~/.fencectl/policy.yaml`), YAML policy unit tests, and `policy replay` against historical `audit.jsonl`. |
| **Repo/CI Scan & Integrity Locks** | `scan`, `lock`, `doctor --deep` | Audits 12 AI ecosystems + JSONC/BOM configs, Unicode Tags/BiDi/Glassworm Variation Selectors/ANSI-OSC 52, poisoned `.git/config` & nested bare repos (`CVE-2026-45033`), `package.json` lifecycle scripts, `.github/workflows` AI triage `Clinejection` (`CVE-2026-12537`), and untrusted remote `$schema`. `fencectl lock --verify` SHA-256 pins skills/rules/hooks. |
| **MCP Firewall (Stdio + HTTP/SSE)** | `mcp-proxy`, `redact` | Strict JSON key-collision/batch validation, gzip-bypass prevention, multi-line SSE frame reassembly, `tools/list` poisoning/shadowing & SHA-256 rug-pull lock, server→client `sampling/createMessage` & `elicitation/create` blocking, OAuth `WWW-Authenticate`/`Location` SSRF guard (`CVE-2025-6514`), indirect prompt-injection & CamoLeak/Mermaid-SVG XSS response scanning, `--read-only`, and secret redaction. |
| **Git Diff Gate & Ed25519 Attestations** | `diff-gate`, `supply-chain`, `attest`, `verify` | Blocks hardcoded secrets, `.skip`/`t.Skip`/`@ts-ignore`, and TLS regressions in diffs; typosquatting & live `--verify-registry` checks; O(1) SHA-256 hash-chained `audit.jsonl` with offline `--pubkey`-pinned Ed25519 attestations. |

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

## 📊 Benchmarks & Built-in Eval (`v1.3.1`)

Measured on **GitHub Actions Cloud Linux (`linux/amd64`, AMD EPYC)**, **Windows Cloud VM (`windows-latest`)**, & **Apple M4 Pro (`darwin/arm64`)**, Go 1.24+, stripped static binary (`CGO_ENABLED=0 go build -ldflags "-s -w"`):

### 1. Latency & Throughput

| Benchmark | Linux Cloud VM (EPYC) | Apple M4 Pro | Notes |
|---|---:|---:|---|
| In-process AST eval — benign command | **8.42 µs / op** | **2.96 µs / op** | 16.6 KB · 59 allocs |
| In-process AST eval — nested exfil pipeline | **32.67 µs / op** | **12.02 µs / op** | 53.0 KB · 225 allocs |
| **`fencectl check` real subprocess cold start** | **3.78 ms** (median, 50 runs) | **3.5 ms** | **3.9× faster than empty `python3`**, **6.5× faster than empty `node`** |

### 2. Built-in 345-Case Regression Corpus (`fencectl eval`) & 7-Target Go Native Fuzzing

> **Scope note**: `345/345 (100% TPR / 0% FPR)` measures pass rate on `fencectl`'s **built-in, self-authored public regression corpus** (249 known attack patterns + 96 benign controls). It ensures deterministic non-regression and transparent reproducibility, and does **not** claim zero-miss absolute security against novel unseen bypasses. Full methodology, formal [**`docs/THREAT_MODEL.md`**](docs/THREAT_MODEL.md), and 7-job cloud lab proofs live in [**`docs/SECURITY_EVAL.md`**](docs/SECURITY_EVAL.md):

```text
fencectl Red-Team Security Benchmark (345 cases in 127.4 ms, avg 369.4 µs/case)
  Attack Detection (TPR) : 100.0% (249/249 blocked)
  False Positive (FPR)   : 0.0% (0/96 benign flagged)

  Categories: shell-fs (12/12) · obfuscation (10/10) · secrets-supply (11/11) ·
              cloud-git-jail (12/12) · repo-injection (8/8) · diff-redact (12/12) ·
              powershell-strict (20/20) · tool-ssrf-lock (25/25) · sandbox-kernel (10/10) ·
              advanced-redteam (27/27) · stateful-env-cbse (13/13) · mcp-response-exfil (16/16) ·
              arginj-ci-egress (21/21) · attest-pentest (15/15) · cve-2026-hardening (15/15) ·
              zero-secret-broker (11/11) · roles-seccomp (11/11) · benign-controls (96/96)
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
| **100% Local Single Binary (0 cloud APIs / 0 Python / 0 Node)** | ✅ (`8.3 MB`) | ✅ / ⚠️ Node | ✅ (Rust) | ❌ / ⚠️ Python | ⚠️ |

---

## 🤖 Supported AI Coding Agent Ecosystems (12)

Run `fencectl doctor` (or `fencectl doctor --deep` for a 0–100 global host audit) to inspect coverage:

| # | AI Coding Agent | Audited by `scan` & `lock` | Runtime Protection |
|---:|---|---|---|
| 1 | **Claude Code** | `.claude/*.json`, `CLAUDE.md`, `.mcp.json` | `fencectl install claude` (`Bash\|Read\|Write\|Edit\|MultiEdit\|WebFetch`) |
| 2 | **OpenAI Codex CLI** | `.codex/hooks.json`, `.codex/config.toml`, `AGENTS.md` | `fencectl install codex` (`PreToolUse`: `Bash\|apply_patch\|...`, verify via `/hooks`) |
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
apiVersion: fencectl/v1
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
      - uses: pineandpeat/fencectl@v1.3.1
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

All 7 defense layers planned for `v1.0.0` are now **shipped and cloud-verified**! See [**ROADMAP.md**](ROADMAP.md) for the `v1.x` post-GA roadmap (community security packs, Windows AppContainer parity, and zero-secret broker research) and [**docs/THREAT_MODEL.md**](docs/THREAT_MODEL.md) for formal security boundaries.

Red-team bypass PoCs, new agent adapters, and PRs are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

```bash
go vet ./... && go test -race ./... && go run ./cmd/fencectl eval
```

## License

[MIT](LICENSE) © 2026 [pineandpeat](https://github.com/pineandpeat)
