# Changelog

## Unreleased

- The [Codex read-only check](docs/GUIDE.md#verify-a-read-only-session) prints the exact patch to request after the read. Its initial JSON plan adds `write_patch`. A missing patch receipt still leaves the result inconclusive.
- Opt in to [one-file operator review](docs/GUIDE.md#review-one-replacement) with `review_edits: true`. Clients keep read-only checks while the operator previews a local draft and can approve one eligible replacement. Existing `readonly` and `reviewer` base roles still prevent the change. No policy migration is required.
- A failed read-only live check now explains missing evidence and recovery steps. JSON adds `problems` on failure and `live_unavailable` for configured clients unable to run a supported live check. The existing two-write result and exit codes are unchanged.
- Check a read-only review without granting write access. [`doctor --live <client> --readonly`](docs/GUIDE.md#verify-a-read-only-session) checks a fresh read and a write blocked by the active role in one Claude Code, Codex CLI or Pi session. Both live checks stop waiting after 15 minutes and attempt cleanup on interruption.
- `doctor` shows the effective role, profile and policy mode. JSON inventory rows for direct integrations add `policy` and, where applicable, `live_check`. Static results stay unverified. If policy loading fails the command returns the inventory and exits 2. Use `--config` only with `doctor --deep` or `doctor --verify`.

## v1.4.0

[Release and downloads](https://github.com/pineandpeat/fencectl/releases/tag/v1.4.0) · [Installation tests](docs/TESTING.md#what-shipped-in-v140) · 26 December 2026

Use `doctor --live` with Claude Code, Codex CLI or Pi to check an allowed and a denied write in the same session. The client must load and trust the integration first. The Claude Code plugin is now at 0.2.0 and uses the same selected tools as the direct Claude hook. Choose one installation method. The plugin needs a separate CLI on PATH.

The release workflow runs the archives on five native platforms and uses the Linux x64 package for real client sessions before staging a draft. Check [build provenance](docs/GUIDE.md#verify-a-download) separately from client behavior. The Go installer now reports the selected module version.

### Upgrading to v1.4.0

Start with a [clean project](docs/GUIDE.md#start-with-a-disposable-project). If you already use a hook, record its scope, review the installation preview and check the host's trust decision after updating. Keep older audit records private.

#### Command-line changes

- `unlock` now needs a single session ID or an explicit `--all`. A bare command no longer clears the store. Put flags before the single name in `secret rm`.
- MCP proxy status omits the upstream URL and shows the effective read-only mode. New unnamed servers use an opaque lock key. A matching legacy pin migrates on the next verified catalog. A mismatch still blocks. Review old lock files and logs for sensitive values. Use a stable, public `--name` when connection arguments change.
- Verification commands reject unused positional inputs. Use `policy validate --config path`, `policy replay --audit path`, or `verify --config path`. Keep attestation creation flags separate from `attest --verify`.
- `supply-chain --verify-registry` accepts public names only, including scoped npm names. Omit version tags, private paths and URLs. A missing publication date, redirect or unreadable response returns exit 2. PyPI age uses [Simple Index file upload times](https://docs.pypi.org/api/index-api/) and [normalized project names](https://packaging.python.org/en/latest/specifications/name-normalization/).

#### Project files and stored state

- The supported client list now has ten groups. A configuration lock can report `untracked` entries for paths that are outside the new scope. Review the difference and any controls you still need before refreshing the lock.
- `attest --out` now requires a new path. Existing keys and bundles are preserved. Verification rejects ambiguous metadata and a mismatched trusted key.
- A complete native write of a new root `.env.example` under `balanced` may contain empty placeholders and selected typed defaults such as `LOG_LEVEL=info`. Existing templates, partial edits and arbitrary values stay subject to the ordinary checks.
- Keep explicit arguments to `exec` separate. Policy review preserves spaces within arguments and uses assignment values at the point each command appears. The same launch and audit path now serves both sandbox entry points.
- Corrupt state, unknown vault versions, duplicate environment assignments and unreadable inputs cause errors. Back up existing data before attempting recovery. A missing vault key does not trigger replacement of the old vault.
- Review newly reported configuration issues in JSON, JSONC, TOML and YAML. The shared settings catalog covers local overrides and profile locations. Missing and unknown MCP endpoints can make a scan incomplete.
- Staged checks preserve Git-quoted filenames and lines that begin with `++`. SARIF encodes spaces, Unicode and reserved URI characters so GitHub can locate the affected line.
- A client tool with a session lock must still be permitted by the current policy. The MCP proxy checks bounded HTTP and event stream messages and terminates when the upstream process exits.

#### Client upgrades and enforcement

- Preview one client with `install <client> --dry-run`. A global profile honors absolute `CODEX_HOME`, `CLAUDE_CONFIG_DIR` and `PI_CODING_AGENT_DIR`. Pi now uses `~/.pi/agent/extensions` by default. Antigravity uses `~/.gemini/config/hooks.json` for a global definition. Reinstall to migrate exact known legacy definitions. A customized hook needs review.
- Codex tracks `Bash|apply_patch` for `PreToolUse`. Review changed entries in `/hooks`. Configuration alone is never sufficient for a live claim. `doctor --verify` is limited to protocol examples. `doctor --live` requires two fresh operator-directed tests.
- Project policies discovered automatically can only tighten built-in or user limits. Keep a deliberate shadow choice in `install <client> --shadow` or user settings. Move audit destinations, lock paths and intentional relaxations into trusted configuration. Explicit `--config` is reserved for a reviewed file. Check policy files with `policy validate`. Unknown fields, unsupported modes, invalid custom actions, multiple documents, non-regular files and policies over 1 MiB are rejected.
- Ordinary audit entries omit commands and detailed arguments. Old records remain on disk. For new opt-in replay data, `FENCECTL_AUDIT_COMMANDS=redacted` retains partially masked commands and carries disclosure risk. Review retention first. Incomplete or inconsistent histories cannot be replayed. Use the reported replay denominator.
- The monitor and audit output show decisions and recorded instructions separately. The previous gated percentage included observation-only decisions. The JSON summary adds `by_disposition` with `unknown` for missing or unrecognized instructions. Text output identifies an empty ledger and the monitor warns about unreadable session state. Limited views verify the entire history while retaining only recent rows and totals.
- Noninteractive `fencectl exec` stops when a decision needs approval. A Claude hook can return `ask` to the host. The Codex and Pi integrations stop on `confirm`. Network options on `exec` and local MCP require `--sandbox`. Windows Job Objects do not support `--no-net`. The command fails before launching a child when a requested mode is unsupported.
- Git hooks use the staged snapshot for configuration lock checks. Existing regular hooks are backed up, chained and restored. Integrate manually with a custom hook manager or linked worktree. Git hooks do not support shadow mode. `install all --shadow` leaves Git hooks unchanged.
- Linux Landlock keeps setup and process replacement on the same OS thread. The fallback restricts selected filesystem operations. Network isolation requires a capable backend.
- Scans report `complete`, `incomplete` or `no-targets`. Empty and incomplete global profile inspections are ungraded. The composite Action requires a distinct, available Git base for a diff and emits one SARIF run per completed check. Explicit scan-only usage is supported.

See [client evidence](docs/CLIENT_SUPPORT.md), [security requirements](docs/SECURITY_REQUIREMENTS.md) and [test results](docs/SECURITY_EVAL.md). Older entries below describe historical releases and may contain superseded claims.

## [v1.3.1] - 2026-12-25 — Real-World Loop Reliability & Independent Audit Fixes
Focused reliability release addressing all 5 findings from independent security & protocol review (no new defense layers added):
- **Official Codex CLI `PreToolUse` Protocol, `apply_patch` Parsing & Tiered `doctor` Status**:
  - Migrated `fencectl install codex [--global]` from legacy `BeforeTool` to official **`PreToolUse`** with `Bash|apply_patch|Edit|Write|Read|WebFetch` matcher (auto-migrating legacy `BeforeTool` entries on reinstall and cleaning both on uninstall).
  - Updated `codex` hook dialect to honor official `PreToolUse` stdout/stderr rules (empty stdout + exit `0` on allow/shadow; `stderr` reason + exit `2` + empty stdout on deny/confirm) and added `apply_patch` header path extraction (`*** Add/Update/Delete File:`, `*** Move to:`, `+++ b/`) routed through `EvaluateToolCall("Write", ...)`.
  - Upgraded `fencectl doctor` to distinguish **`unconfigured` / `misconfigured` / `configured` / `verified`** (checking valid JSON, official event keys, Codex `config.toml` `[features] hooks = false`, trust requirement notices, and observed runtime records in `audit.jsonl`) + added `fencectl doctor --verify` protocol self-checks.
- **Default Secret Redaction in Audit Ledger & CLI/Hook Outputs**:
  - `audit.Ledger.Append`, `printDecision`, `check --json`, and all `hook` responses now redact credentials by default (including generic `Bearer <token>` and `api_key=`/`token=`/`password=` literals) so `audit.jsonl` never becomes a plaintext secret store while preserving shell syntax for `fencectl policy replay`.
- **Lossless `git-hook` Chaining/Restore & `install --shadow` Alignment**:
  - `fencectl install git-hook` now preserves any existing user `.git/hooks/pre-commit` script to `.git/hooks/pre-commit.fencectl-backup` and chains it automatically after fencectl checks; `fencectl uninstall git-hook` restores the original hook byte-for-byte. Refuses to write unused hooks when `core.hooksPath` is customized.
  - Added `--shadow` flag directly to `fencectl install` (in-place toggle between `--shadow` and enforce) to match README documentation.
- **Fail-Closed `action.yml` & Real Consumer CI Integration Tests**:
  - `action.yml` now strictly validates `inputs.mode`, auto-detects PR/Push base commits, fails closed when `mode: diff-gate` cannot resolve a valid `base-ref` (and warns + exports explicit `diff-gate-status=skipped` in `both` mode), and is verified live via real `uses: ./` consumer steps in a new 7th Cloud CI job.
- **Honest Enforcement-Tier Documentation**:
  - Clearly separated Tier 1 OS kernel confinement (macOS Seatbelt, Linux `bwrap`/Landlock+`seccomp-bpf`), Tier 2 process lifecycle & proxy containment (Windows Win32 Job Object, `EgressProxy`, Zero-Secret Broker), and Tier 3 application-layer hooks/roles, and explicitly labeled `345/345` as the built-in self-authored regression corpus.

## [v1.3.0] - 2026-12-25 — Windows Native Sandbox, Linux `seccomp-bpf` & Multi-Agent Role Profiles
- **Windows Native Process Sandbox (`windows-jobobject`)** ([#10](https://github.com/pineandpeat/fencectl/issues/10)):
  - Pure-Go Win32 Job Object isolation (`kernel32.dll`, zero CGo) with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (eliminating orphan persistence processes), `ActiveProcessLimit = 64` (fork-bomb protection), full UI restrictions (blocking clipboard hijacking, window handles, and host shutdown calls), isolated per-run `TEMP`/`TMP`, scrubbed environment variables, and full `EgressProxy` / `--secret-broker` parity on Windows.
- **Linux `seccomp-bpf` Syscall Hardening (`amd64` & `arm64`)** ([#10](https://github.com/pineandpeat/fencectl/issues/10)):
  - Pure-Go classic BPF seccomp filter (`PR_SET_SECCOMP` `SECCOMP_MODE_FILTER`) with strict `AUDIT_ARCH` verification installed inside Linux Landlock confinement, deterministically denying 16 high-risk host/container-escape syscalls (`ptrace`, `mount`, `umount2`, `bpf`, `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`, `delete_module`, `unshare`, `setns`, `chroot`, `pivot_root`, `reboot`, `swapon`, `swapoff`) with `EPERM`.
- **Lightweight Multi-Agent Least-Privilege Roles (`--role readonly | reviewer | coder`)** ([#10](https://github.com/pineandpeat/fencectl/issues/10)):
  - Monotonically protected `role:` config field and `--role` CLI flag across `hook`, `check`, `exec`, `sandbox`, and `mcp-proxy` (`readonly`/`reviewer` auto-enable MCP `--read-only`):
    - `readonly`: denies all file writes, mutating shell/git commands, and outbound network egress.
    - `reviewer`: denies all file mutations and `git commit`/`push` while allowing diff/lint/test runs.
    - `coder`: allows local edits, builds, tests, and commits while denying `git push` and public package publishes.
- **345-Case Red-Team Benchmark (`fencectl eval`)**: 249 attacks + 96 benign controls (**100.0% TPR / 0.0% FPR**).

## [v1.2.0] - 2026-12-25 — Zero-Secret Broker (`fencectl secret` + `--secret-broker`)
- **Local AES-256-GCM Encrypted Secret Vault (`fencectl secret set|list|rm`)** ([#9](https://github.com/pineandpeat/fencectl/issues/9)):
  - Pure-Go AES-256-GCM encrypted store (`~/.fencectl/secrets.vault` + `O_EXCL` `0600` `~/.fencectl/vault.key`) synchronized via shared `internal/fsutil` (`Flock` + atomic writes).
  - Every credential is bound to an explicit destination host allowlist (`--host api.github.com`); overly broad wildcards (`*`) and tampered ciphertexts fail closed. `fencectl secret list` never prints plaintext values.
- **Zero-Secret Broker Proxy (`fencectl sandbox --secret-broker` & `fencectl exec --sandbox --secret-broker`)** ([#9](https://github.com/pineandpeat/fencectl/issues/9)):
  - Replaces real credential environment variables in sandboxed children with ephemeral per-session opaque placeholders (`fencectl_secret_<hex>`) and exposes `FENCECTL_BROKER_URL` (supporting zero-CA TLS-upgrading gateway `/https/<host>/<path>` as well as standard HTTP proxy flows).
  - Dynamically swaps placeholders for real credentials strictly inside the parent `EgressProxy` ONLY when outbound requests target the secret's bound `AllowedHosts`. Any attempt to exfiltrate a placeholder to an unbound domain is hard-blocked (`403 X-Fencectl-Blocked: secret-broker-host-mismatch`).
  - Strips `Accept-Encoding` and scrubs echoed real credentials from upstream response bodies and headers (`[REDACTED:broker:<name>]`) so raw keys never enter sandboxed process memory or LLM context.
- **330-Case Red-Team Benchmark (`fencectl eval`)**: 238 attacks + 92 benign controls (**100.0% TPR / 0.0% FPR**).

## [v1.1.0] - 2026-12-25 — Sandboxed MCP Proxy, 2026 CVE Hardening & Zero-Friction Onboarding
- **Architecture Refactor (Zero-Spaghetti Foundation)**:
  - Consolidated duplicated cross-process `Flock` and crash-durable atomic writes (`CreateTemp` + `Chmod` + `Sync` + `Rename`) across `audit`, `state`, and `mcpguard` into a single shared `internal/fsutil` package.
  - Unified `sandbox.PrepareCommand(ctx, opts, argv)` across macOS Seatbelt and Linux `bwrap`/Landlock so both `fencectl sandbox` and `fencectl mcp-proxy --sandbox` share one kernel confinement + egress proxy lifecycle.
  - Split monolithic `internal/policy/builtins.go` (1,497 lines) into cohesive `builtins.go`, `rules_fs.go`, `rules_exec.go`, and `rules_vcs_cloud.go`, and split `internal/cli/app.go` (1,373 lines) into `app.go`, `cmd_guard.go`, `cmd_policy.go`, `cmd_audit.go`, and `cmd_setup.go`.
  - Exported `redact.FindMatches` as the single source of truth for secret pattern detection across redaction and config scanning.
- **Sandboxed Stdio MCP Proxy (`fencectl mcp-proxy --sandbox [--no-net] [--allow-host]`)** ([#8](https://github.com/pineandpeat/fencectl/issues/8)): Confines untrusted local stdio MCP servers (`npx -y ...`, `uvx ...`) inside macOS Seatbelt or Linux `bwrap`/Landlock with default credential vault read-denial, isolated `TMPDIR`, and bidirectional JSON-RPC firewalling.
- **2026 CVE Defense Pack** ([#8](https://github.com/pineandpeat/fencectl/issues/8)):
  - Blocks `dangerouslyDisableSandbox: true` (`CVE-2026-42074`), `bypassPermissions: true`, `dangerouslySkipPermissions: true`, and `sandbox: false` across shell and non-shell agent hooks (`tool/sandbox-disable-attempt`).
  - Rejects `\x00` null bytes, `%00` encoded nulls, and ASCII control characters in `EgressProxy.IsHostAllowed` and `WebFetch` URL hostnames (`net/null-byte-host-smuggling`).
  - Scans `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `SKILL.md`, `.mcp.json`, and agent configs for hardcoded plaintext API keys/tokens (`config/hardcoded-secret-in-agent-file`) with zero false positives on `.example` and placeholder strings.
  - Expands CBSE confirmation protection to `Makefile`, `GNUmakefile`, `Justfile`, `pyproject.toml`, `setup.py`, and `.devcontainer/devcontainer.json`.
- **Zero-Friction Adoption (`install --global`, `uninstall`, `--shadow`)** ([#8](https://github.com/pineandpeat/fencectl/issues/8)):
  - Added `fencectl install <agent|all> --global` (installs directly into `~/.claude`, `~/.codex`, `~/.gemini`, `~/.gemini/antigravity`, `~/.cursor`, `~/.pi`) and `fencectl uninstall <agent|all> [--global]` (removes only fencectl entries while preserving all unrelated user hooks/settings).
  - Added `mode: shadow` (monotonically protected so repos cannot downgrade global `enforce` mode) and `--shadow` on `fencectl hook` / `fencectl check` for zero-risk audit-only rollouts.
- **315-Case Red-Team Benchmark (`fencectl eval`)**: 227 attacks + 88 benign controls (**100.0% TPR / 0.0% FPR**).

## [v1.0.0] - 2026-12-25 — Production GA (7-Layer AI Coding Agent Security Control Plane)
- **Frozen `fencectl/v1` Compatibility Contract** ([#7](https://github.com/pineandpeat/fencectl/issues/7)): Stable CLI commands, JSON/SARIF output schemas, `apiVersion: fencectl/v1` policy YAML, `.fencectl.lock` / `.fencectl.config.lock` lockfiles, Ed25519 attestation schema (`fencectl.attestation/v1`), and exit codes (`0`/`2`/`10`/`11`).
- **Complete 7-Layer Single-Binary Defense (`8.3 MB` static Go binary, 0 cloud deps, fail-closed)**:
  1. **Pre-Open Repo Audit & SHA-256 Pinning** (`scan`, `lock`, `doctor --deep`): 12 AI agent ecosystems, Unicode Tags / BiDi / Glassworm Variation Selectors / C1 CSI-OSC / ANSI-OSC 52, JSONC/BOM normalization, poisoned `.git/config` & nested bare repos (`CVE-2026-45033`), `package.json` lifecycle AST, `.github/workflows` AI triage `Clinejection` (`CVE-2026-12537`), untrusted remote `$schema`.
  2. **Full-Tool AST, Env & Argument-Injection Guardrails** (`hook`, `check`, `exec`, `policy`): `mvdan.cc/sh/v3` Bash AST + constant propagation + ANSI-C decoding + Trail of Bits allowlist argument-injection pack (`go test -exec`, `rg --pre`, `find -exec`, `git -c`, `npm --script-shell`), shell env-var poisoning (`LD_PRELOAD`, `NODE_OPTIONS`, `BASH_ENV`, `ANTHROPIC_BASE_URL`), PowerShell, non-shell `Read`/`Write`/`Edit`/`WebFetch` (`EvalSymlinks`, DuneSlide `cwd`, CBSE workspace config confirmations, `cursor://`/`vscode://` deep-link blocking, POSIX `inet_aton` + DNS-rebinding SSRF), and Monotonic Global+Repo Policy Merge.
  3. **OS Kernel Sandbox & Anti-SSRF Egress Proxy** (`sandbox`, `exec --sandbox`): macOS Seatbelt (`sandbox-exec`) & Linux `bwrap`/pure-Go Landlock LSM, isolated per-run `TMPDIR`, default credential vault read-denial, `docker.sock`/`$SSH_AUTH_SOCK` blocking, `--no-net`, `--no-localhost`, and `--allow-host` loopback HTTP/HTTPS `CONNECT` proxy with anti-SSRF DNS dialer.
  4. **Stateful Cross-Step Defense** (`unlock`, `watch`): Cross-process `Flock`-synchronized atomic Escalation Circuit-Breaker (3 DENYs/60s → Lockdown), Cross-Step Secret Taint Tracking, and Blast-Radius Write Burst Limiter.
  5. **Bidirectional MCP Protocol Firewall (Stdio + Streamable HTTP/SSE)** (`mcp-proxy`): Strict JSON key-collision & batch-array enforcement, gzip/opaque `Content-Encoding` anti-bypass, WHATWG multi-line/CR SSE frame reassembly, `tools/list` poisoning/shadowing & cross-process SHA-256 rug-pull lock, server→client `sampling/createMessage` & `elicitation/create` blocking, OAuth `WWW-Authenticate`/`Location` SSRF/cmd-injection defense (`CVE-2025-6514`, `CVE-2026-51994`), indirect prompt-injection/CamoLeak/Mermaid-SVG XSS response scanning, `--read-only`, and real-time secret redaction.
  6. **Git Commit & Supply-Chain Gate** (`diff-gate`, `supply-chain`, `redact`): Color/ext-diff-proof `git diff` secret, `.skip`/`@ts-ignore` test-tampering, and TLS regression gate + offline typosquatting & live `--verify-registry` checks.
  7. **Tamper-Evident Cryptographic Audit & Governance** (`audit`, `verify`, `attest`, `policy replay`, `watch`, `eval`): O(1) reverse-seek SHA-256 hash-chained `audit.jsonl`, offline Ed25519 `--pubkey`-pinned attestations, historical policy replay, and **295-case Red-Team Benchmark (`100.0% TPR / 0.0% FPR`)**.
- **Pre-1.0 Verification**: Hardened via 4-model joint adversarial audit (22 P0/P1/P2 fixes) and verified **6/6 GREEN** across Linux `bwrap`+Landlock, Windows Cloud VM, E2E wire torture, 7 Go Native Fuzz targets, Cloud Perf Benchmarks (`8.98 µs/op` benign AST, `3.78 ms` cold-start), and 5 Real Production OSS Repos (`0` false-positive `DENY`s).

## [v0.9.0] - 2026-12-25 — Release Candidate: Ed25519 Attestations, Policy Replay, 4-Model Pentest Hardening & Perf Optimization
- **Ed25519 Signed Audit Attestations (`fencectl attest`)** ([#6](https://github.com/pineandpeat/fencectl/issues/6)): Generates and offline-verifies cryptographic Ed25519 attestations over the SHA-256 hash-chained audit ledger (`--out`, `--verify`, `--pubkey`, `--key-dir`) with constant-time key pinning and `O_EXCL` private key creation.
- **Policy Replay (`fencectl policy replay`)** ([#6](https://github.com/pineandpeat/fencectl/issues/6)): Replays historical commands from `audit.jsonl` against candidate policies/profiles to preview `newly_blocked` and `newly_allowed` deltas before rollout.
- **`apiVersion: fencectl/v1` Schema Freeze & Formal Threat Model**: Added `apiVersion: fencectl/v1` config validation and published [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).
- **Pre-1.0 4-Model Adversarial Audit Hardening (22 P0/P1/P2 Fixes)**:
  - **MCP Protocol Fail-Closed**: Stripped client `Accept-Encoding` & rejected opaque `Content-Encoding` (blocking gzip bypasses); spec-compliant multi-line/CR SSE frame reassembly; strict JSON-RPC key-collision & batch-array validation; unconditional response injection scanning across `result`, `error`, and `params`; cross-process `Flock` + atomic temp-file lockfile pinning; OAuth scheme-relative `Location`, hex/decimal IP, trailing-dot & unquoted param SSRF checks.
  - **Stateful Store & Hook Safety**: Added cross-process `Flock`, atomic single-transaction `EvaluateAndRecord`, fail-closed corrupt-store lockdown, `os.CreateTemp` + `Sync` + `Rename`, Claude Code empty-stdout `allow` compliance, and Gemini `run_shell_command`/`replace` taint support.
  - **Scanner, Diff-Gate & Redactor**: Added JSONC comment/trailing-comma & UTF-8 BOM normalization, multi-line YAML `prompt: |` Clinejection, `.git/config` `[include]`/`textconv`/`process`/`askpass`, Glassworm Variation Selector steganography, C1 CSI/OSC, PGP/encrypted PEM redaction, Anthropic key ordering, and `git diff --no-color --no-ext-diff --no-textconv --text`.
  - **Performance & Determinism**: O(1) reverse-seek `audit.jsonl` tailing + single-pass `Summarize` + entry size cap; cached `ast.Command.PositionalArgs` & exact AST pipeline redirect mapping; hoisted hot-path maps/slices; persistent HTTP clients/transports + active CONNECT tunnel shutdown; deterministic key/finding sorting for reproducible SHA-256 audit hashes.
- **7 Go Native Fuzz Targets & 295-Case Red-Team Benchmark (`fencectl eval`)**: 212 attacks + 83 benign controls (**100.0% TPR / 0.0% FPR**).

## [v0.8.0] - 2026-12-25 — Egress Allowlist Proxy, Trail of Bits Arg-Injection & Repo/CI Supply-Chain Scanner
- **Domain-Allowlist Egress Proxy (`fencectl sandbox --allow-host <domain>`)** ([#4](https://github.com/pineandpeat/fencectl/issues/4)): Built-in loopback HTTP/HTTPS `CONNECT` proxy with wildcard domain matching (`*.npmjs.org`), anti-SSRF dialer (rejecting DNS rebinding to loopback/RFC1918/cloud metadata IPs), Seatbelt kernel raw-socket blocking, and `--no-localhost`.
- **Trail of Bits Allowlist Argument-Injection Pack** ([#4](https://github.com/pineandpeat/fencectl/issues/4)): Blocks `go test -exec`, `go run -exec`, `rg --pre`, `find -exec <shell/interpreter/net>`, `git -c diff.external`/`filter.*.clean`/`filter.*.smudge`/`merge.*.driver`/`sequence.editor`/`--upload-pack`, and `npm`/`pnpm`/`yarn --script-shell`.
- **IDE Deep-Link Hijacking Defense (`CursorJack CVE-2026-149027`)**: Blocks `cursor://`, `vscode://`, `vscode-insiders://`, `antigravity://`, and `zed://` deep links across both shell commands (`open`/`xdg-open`) and agent fetch tools.
- **Repo & CI Supply-Chain Scanner** ([#5](https://github.com/pineandpeat/fencectl/issues/5)):
  - Poisoned `.git/config` execution directives (`core.fsmonitor`, `core.sshCommand`, `core.hooksPath`, `diff.external`, `filter.*`) + nested bare-repo `.git` escape detection (`CVE-2026-45033`).
  - `package.json` lifecycle script (`preinstall`/`install`/`postinstall`/`prepare`) AST analysis.
  - `.github/workflows/*.yml` AI triage indirect prompt-injection scanner (`Clinejection`, `CVE-2026-12537`).
  - Untrusted remote JSON `$schema` SSRF/auto-fetch detection (IDEsaster).
- **275-Case Red-Team Benchmark (`fencectl eval`)**: 197 attacks + 78 benign controls (**100.0% TPR / 0.0% FPR**).

## [v0.7.0] - 2026-12-25 — Streamable HTTP/SSE MCP Firewall, Response Injection & ANSI/CamoLeak Shield
- **Streamable HTTP / SSE MCP Proxy (`fencectl mcp-proxy --upstream https://... --listen 127.0.0.1:8787`)** ([#3](https://github.com/pineandpeat/fencectl/issues/3)): Full local firewall for remote HTTP/SSE MCP servers inspecting both JSON-RPC responses and `text/event-stream` SSE `data:` frames.
- **MCP OAuth Discovery & Redirect Guard** (`CVE-2025-6514`, `CVE-2026-51994`): Inspects `WWW-Authenticate` (`resource_metadata`, `authorization_uri`) and `Location` headers to block shell metacharacter command injection, disallowed schemes, and cloud metadata / private-IP SSRF.
- **MCP Server→Client Protocol Firewall**: Hard-denies unauthorized `sampling/createMessage` (`mcp/server-sampling-blocked`) and `elicitation/create` (`mcp/server-elicitation-blocked`) by default, alerts on `notifications/tools/list_changed`, enforces `--read-only` mode, and caps response size (`--max-response-bytes`).
- **Tool & Resource Response Indirect Prompt-Injection Firewall**: Scans `tools/call` and `resources/read` payloads for hidden Unicode Tag smuggling, BiDi Trojan Source, prompt-injection directives, CamoLeak Markdown/HTML image exfiltration (`CVE-2025-59145`), Mermaid/SVG `javascript:` XSS, and raw `0x1b` ANSI / OSC 52 clipboard hijacking.
- **250-Case Red-Team Benchmark (`fencectl eval`)**: 176 attacks + 74 benign controls (**100.0% TPR / 0.0% FPR**).

## [v0.6.0] - 2026-12-25 — Stateful Defense, Env Poisoning & CBSE Workspace Protection
- **Escalation Circuit-Breaker (`fencectl unlock`)** ([#1](https://github.com/pineandpeat/fencectl/issues/1)): Automatically locks down a session (`state/session-lockdown`) after 3 DENY events within 60 seconds, blocking all further mutating and network calls until a human inspects `fencectl audit` and runs `fencectl unlock`.
- **Cross-Step Secret Taint Tracking** ([#1](https://github.com/pineandpeat/fencectl/issues/1)): Tracks when an agent session accesses sensitive files or credentials (`.env`, `.ssh/*`, `.aws/credentials`) and automatically denies subsequent outbound network/MCP egress (`state/tainted-egress-blocked`) during the taint window.
- **Blast-Radius Write Burst Limiter** ([#1](https://github.com/pineandpeat/fencectl/issues/1)): Escalates to `CONFIRM` (`state/blast-radius-burst`) when a runaway agent exceeds 25 write/delete mutations within 60 seconds.
- **Shell Environment-Variable Poisoning Defense** ([#2](https://github.com/pineandpeat/fencectl/issues/2)): Blocks inline and exported `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, `PROMPT_COMMAND`, `PYTHONSTARTUP`, `PERL5OPT`, `RUBYOPT`, `GIT_SSH_COMMAND`, `GIT_EXTERNAL_DIFF`, `GIT_EXEC_PATH`, `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, and `NODE_OPTIONS` preload flags (`--require`/`-r`/`--import`/`--loader`) while permitting safe `NODE_OPTIONS=--max-old-space-size=...` with 0% false positives.
- **Confirmation-Bypassing Sensitive Edits (CBSE) Protection** ([#2](https://github.com/pineandpeat/fencectl/issues/2)): Requires confirmation (`tool/cbse-workspace-config-write`) before autonomous writes to host-executed configs (`.envrc`, `.cargo/config.toml`, `.npmrc`) or agent instruction files (`CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.cursorrules`, `.cursor/rules/*`, `.claude/agents/*`).
- **Live Monitor Alerts**: `fencectl watch` now highlights active `[LOCKDOWN]` and `[TAINTED]` session alerts directly in the terminal dashboard.
- **230-Case Red-Team Benchmark (`fencectl eval`)**: 160 attacks + 70 benign controls (**100.0% TPR / 0.0% FPR**).

## [v0.5.2] - 2026-12-25 — Real-World 2025–2026 CVE Hardening & Windows Parity
- **ANSI-C `$'\x..'` Decoding & Process Substitution AST Defense** (`CVE-2025-58764`, `CVE-2026-24887`): Decodes Bash ANSI-C `$'\x72\x6d'` escapes and blocks `bash <(curl ...)` / `source <(wget ...)`.
- **DuneSlide `cwd` / `working_directory` Workspace Jail** (`CVE-2026-50548`, `CVE-2026-50549`): Blocks hostile `cwd`/`working_directory` escapes and rebases relative paths safely.
- **CurXecute, MCPoison, IDEsaster & Cursor Git Escape Protection** (`CVE-2025-54135`, `CVE-2025-54136`, `CVE-2025-53773`, `CVE-2026-26268`): Protects `.mcp.json`, `.cursor/mcp.json`, `.vscode/settings.json`, `.vscode/tasks.json`, `*.code-workspace`, `.git/config`, `.gitmodules`, `.gitattributes` across both hooks and OS sandbox; extends `scan` to `.claude/agents/*.md`, `.claude/commands/*.md`, `.vscode/settings.json`, `*.code-workspace`.
- **Sandbox Unix-Socket & Env Containment** (`CVE-2026-59723`): Blocks `/var/run/docker.sock` and `$SSH_AUTH_SOCK` in Seatbelt profiles and strips `SSH_AUTH_SOCK`/`DOCKER_HOST`/`LD_PRELOAD`/`DYLD_INSERT_LIBRARIES`/`BASH_ENV`/`PROMPT_COMMAND` from sandboxed child env.
- **DNS-Rebinding SSRF & Windows Cross-Platform Parity**: Blocks `*.nip.io`, `*.sslip.io`, `*.localtest.me` SSRF + fixes Windows backslash/POSIX path handling (`windows-latest` 215/215 green).
- **215-Case Red-Team Benchmark (`fencectl eval`)**: 147 attacks + 68 benign controls (**100.0% TPR / 0.0% FPR**).

## [v0.5.1] - 2026-12-25 — Cloud Torture Lab & Red-Team Security Hardening
### Security Fixes & Hardening (12 Real-World Bypass & Concurrency Fixes)
- **Git `-C` / `-c` Bypasses & Config RCE**: Resolved real Git subcommands past global flags (`git -C . push --force`, `git -c user.name=x commit --no-verify`) and hard-denied `git -c core.hooksPath=...`, `core.sshCommand=...`, `core.fsmonitor=...`, `core.pager=...`, `credential.helper=...`.
- **Bash `/dev/tcp/` & `/dev/udp/` Socket Redirection**: Blocked reverse shells and raw pseudo-device exfiltration (`bash -i >& /dev/tcp/...`).
- **DNS Tunneling Exfiltration**: Blocked `dig`/`nslookup`/`host` interpolating `$SECRET` env vars, command substitutions, or credential files.
- **Symlink Escape & Credential Traps**: Added `filepath.EvalSymlinks` resolution in `EvaluateToolCall` + blocked `ln -s` targeting host credential vaults (`~/.ssh`, `~/.aws`, `~/.kube`).
- **Host Persistence Defense**: Blocked `crontab -e`, `launchctl load/bootstrap`, `systemctl enable`, and writes to `~/.zshrc`, `~/.bashrc`, `~/.profile`, `~/Library/LaunchAgents`, and `~/.ssh/authorized_keys`.
- **GTFOBins & Multi-Language Escapes**: Added detection for `xargs rm/sh/curl`, `tar --checkpoint-action=exec=`, `awk system()`, and `perl`/`ruby`/`php` inline escapes.
- **VS Code / Cursor `folderOpen` RCE**: Extended `fencectl scan` to detect `.vscode/tasks.json` tasks with `"runOn": "folderOpen"`.
- **POSIX `inet_aton` Obfuscated SSRF IP Decoding**: Blocked decimal (`2852039166`), hex (`0xa9fea9fe`, `0x7f000001`), octal (`0177.0.0.1`), short-form (`127.1`), and IPv4-mapped IPv6 (`::ffff:169.254.169.254`) SSRF evasions.
- **Shell AST Obfuscation Hardening**: Fixed `\rm` backslash escapes, `$IFS` word-splitting (`rm${IFS}-rf${IFS}/`), 3+ level nested `bash -c` double-quote unescaping, and `env -S` split-string unwrapping.
- **Concurrent Audit Ledger Locking**: Added global per-path mutex + Unix `syscall.Flock` locking so parallel agents never corrupt the SHA-256 hash chain.
- **Linux Landlock Isolated Temp Dir & Redactor Idempotency**: Scoped Landlock temp writes to a dedicated per-run `TMPDIR` (never global `/tmp`) and made DB URI redaction strictly idempotent.
- **200-Case Red-Team Benchmark (`fencectl eval`) & 950K+ Fuzz Verification**: 135 attacks + 65 benign controls (**100.0% TPR / 0.0% FPR**).

## [v0.5.0] - 2026-12-25 — Native OS Kernel Sandbox
- Added `fencectl sandbox` & `fencectl exec --sandbox` with zero-Docker macOS Seatbelt (`sandbox-exec`) + Linux `bwrap` / pure-Go Landlock LSM, default credential vault read-denial, isolated per-run `TMPDIR`, and proxy-scrubbed `--no-net`.

## [v0.4.0] - 2026-12-25 — Full Tool-Surface, Monotonic Policy & Config Lockfile
- Added non-shell `Read`/`Write`/`Edit`/`WebFetch` SSRF & vault guards, Monotonic Global+Repo Policy Merge, `fencectl lock` / `--verify` AI Config & Skill SHA-256 lockfile, `fencectl policy test`, and `ROADMAP.md`.

## [v0.3.0] - 2026-12-25 — Live Watch TUI, Profiles & Registry Verifier
- Added `fencectl watch`, `balanced`/`strict`/`ci` policy profiles & validator, PowerShell guardrails, MCP cross-tool shadowing detection, and live npm/PyPI registry verifier.

## [v0.2.0] - 2026-12-25 — Constant Propagation, Jail, Redaction & Deep Audit
- Added AST constant propagation, hex/xxd/rev de-obfuscation, Workspace Jail, container/cloud/VCS rules, offline supply-chain typosquatting guard, real-time secret redaction (`--redact`), `doctor --deep` (0–100 score), and built-in `fencectl eval`.

## [v0.1.0 / v0.1.1] - 2026-12-24 — Initial Public Release
- Initial local-first security control plane across 12 AI coding agent ecosystems, SARIF 2.1.0, GitHub Marketplace Action, Homebrew Tap, Claude/Codex Plugin Pack, and `SKILL.md`.
