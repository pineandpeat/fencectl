# fencectl Threat Model & Security Guarantees (`v1`)

`fencectl` is a **100% local-first, zero-cloud-dependency, fail-closed** security control plane and OS kernel sandbox for autonomous AI coding agents.

---

## 1. Protected Assets

1. **Host Credential Vaults**: `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, `~/.config/gh`, `~/.docker/config.json`, OS Keychains, browser credential stores.
2. **Workspace & Repository Integrity**: Git hooks (`.git/hooks`), `.git/config`, CI/CD workflows (`.github/workflows`), IDE tasks/settings (`.vscode/tasks.json`, `.vscode/settings.json`, `*.code-workspace`), and AI agent configs/skills (`.claude/`, `.codex/`, `.cursor/`, `.mcp.json`, `SKILL.md`).
3. **Host Persistence & Runtime Environment**: Shell startup files (`~/.zshrc`, `~/.bashrc`), `crontab`, macOS `LaunchAgents`, Linux `systemd`, dynamic linkers (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`), and host daemon sockets (`/var/run/docker.sock`, `$SSH_AUTH_SOCK`).
4. **Source Code & Secrets**: Uncommitted secrets, API keys, DB credentials, and unit test/TLS integrity.

---

## 2. Adversary Model (In-Scope Threats)

| Threat Class | Real-World Examples / CVEs | Primary `fencectl` Defenses |
| --- | --- | --- |
| **Untrusted Repository Poisoning** | `CVE-2025-54135` (CurXecute), `CVE-2025-53773` (IDEsaster), `CVE-2026-21852`, `CVE-2026-45033` (Bare Repo), `CVE-2026-12537` (Clinejection) | `fencectl scan`, `fencectl lock --verify`, Unicode Tag / BiDi / ANSI scanner, `.git/config` + `package.json` + `.github/workflows` scanner |
| **Indirect Prompt Injection & Exfiltration** | `CVE-2025-59145` (CamoLeak), Mermaid/SVG XSS, OSC 52 clipboard hijack, MCP tool/resource response poisoning | `fencectl mcp-proxy` response firewall, CamoLeak Markdown/HTML exfil scanner, raw `0x1b` ANSI/OSC 52 firewall, cross-step Secret Taint Tracking |
| **Rogue / Compromised MCP Servers** | `CVE-2025-54136` (MCPoison), `CVE-2025-6514` (mcp-remote OAuth RCE), `CVE-2026-51994`, `sampling/createMessage` hijack | `fencectl mcp-proxy` (stdio + Streamable HTTP/SSE), SHA-256 `.fencectl.lock` rug-pull pinning, server→client `sampling`/`elicitation` denial, OAuth header SSRF/cmd-injection guard, `--read-only` |
| **Shell AST Obfuscation & Allowlist Escapes** | `CVE-2025-58764`, `CVE-2026-24887`, Trail of Bits allowlist bypasses (`go test -exec`, `rg --pre`, `find -exec`, `git -c`), `$'\x72\x6d'`, `$IFS`, `bash <(curl)` | `mvdan.cc/sh/v3` Bash AST parser + constant propagation + ANSI-C decoding + nested `bash -c` unwrapping + env-var poisoning guard (`LD_PRELOAD`, `NODE_OPTIONS`, `BASH_ENV`) |
| **Non-Shell Tool & Workspace Jail Escapes** | `CVE-2026-50548/50549` (DuneSlide `cwd` shift), `CVE-2026-26268` (Cursor Git Escape), symlink traps, `CVE-2026-149027` (CursorJack deep links) | `EvaluateToolCall` with `EvalSymlinks`, `cwd` validation, CBSE confirmation for `.envrc`/`.cargo/config.toml`/`CLAUDE.md`, `cursor://`/`vscode://` deep-link blocking, POSIX `inet_aton` + DNS-rebinding SSRF guard |
| **Runaway Agent / Multi-Step Escalation** | Looping retries, blind destructive `rm -rf`, chained secret read → network exfil | Escalation Circuit-Breaker (3 DENYs/60s → Lockdown + `fencectl unlock`), Cross-Step Secret Taint Tracking, Blast-Radius Write Burst Limiter |
| **Kernel-Level Containment Bypass** | Arbitrary compiled binaries or polyglot scripts bypassing shell-level inspection | `fencectl sandbox` (macOS Seatbelt / Linux `bwrap` + Landlock LSM), default vault read-denial, per-run isolated `TMPDIR`, `docker.sock` / `$SSH_AUTH_SOCK` denial, `--no-net` & `--allow-host` anti-SSRF egress proxy |
| **Policy & Audit Tampering** | Malicious repo `.fencectl.yaml` weakening global security; deleting/editing audit logs | Monotonic Policy Merge (`~/.fencectl/policy.yaml` + repo `.fencectl.yaml`), SHA-256 hash-chained `audit.jsonl` with `Flock`, offline Ed25519 `fencectl attest` |

---

## 3. Core Security Invariants

1. **Fail-Closed by Default**: Unparseable shell syntax, malformed hook JSON, or invalid policy YAML results in `DENY` (never silent `ALLOW`).
2. **Monotonic Policy Strengthening**: Repository-local `.fencectl.yaml` may only tighten security posture relative to global `~/.fencectl/policy.yaml` — never disable rules, weaken `strict` to `balanced`, or turn off `fail_closed`.
3. **Zero Cloud Telemetry**: `fencectl` makes zero background network calls. Optional network access occurs strictly when explicitly requested (`supply-chain --verify-registry`, `mcp-proxy --upstream`, or `sandbox --allow-host`).
4. **Defense in Depth**: Static repo scanning (`scan`/`lock`) → Hook/MCP pre-execution AST + stateful inspection (`hook`/`mcp-proxy`) → OS kernel sandboxing (`sandbox`) → Output secret redaction (`--redact`) → Pre-commit gate (`diff-gate`) → Cryptographic audit (`verify`/`attest`).

---

## 4. Non-Goals, Enforcement Tiers & Out-of-Scope Boundaries

To avoid conflating kernel enforcement with application-layer controls, `fencectl` classifies its guarantees into three explicit tiers:

- **Tier 1 (OS Kernel Mandatory Confinement)**: macOS Seatbelt (`sandbox-exec`) and Linux `bwrap` / Landlock LSM + pure-Go `seccomp-bpf` enforce filesystem write boundaries, credential vault read denials, network isolation, and 16 high-risk syscall denials in the host kernel.
- **Tier 2 (Process Lifecycle & Proxy Containment)**: Windows Win32 Job Object (`windows-jobobject`) enforces descendant termination (`KILL_ON_JOB_CLOSE`), active-process caps, and UI/clipboard limits, paired with `EgressProxy` and Zero-Secret Broker (`--secret-broker`). It does **not** provide per-path Windows kernel file ACLs or WFP raw-socket firewalling.
- **Tier 3 (Application-Layer Hooks, MCP Firewall & Policy Roles)**: `hook` (Claude Code & Codex `PreToolUse` including `apply_patch`), `--role readonly|reviewer|coder`, `mcp-proxy`, `scan`, `lock`, and `diff-gate` enforce policy deterministically on intercepted invocations, and require agent-side hook enablement and user trust (e.g. Codex `/hooks`).

Explicitly out of scope:
- **Root / Kernel Zero-Days**: `fencectl` runs as an unprivileged user process and does not defend against a compromised host kernel or local root attacker.
- **Unmonitored Direct Execution**: Commands executed outside `fencectl` hooks, `mcp-proxy`, `exec`, or `sandbox` are not intercepted.
- **Semantic Business-Logic Bugs**: `fencectl` blocks security/destructive primitives, secret leaks, test/TLS tampering, and prompt injections — it is not a replacement for human code review of business logic.
- **Benchmark Completeness**: Passing 100% of the built-in 345-case public regression corpus proves deterministic non-regression on known attack classes, not absolute immunity against novel bypasses.
