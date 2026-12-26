# `fencectl` Security Roadmap (`v0.1.0` → `v1.3.0` & Beyond)

`fencectl` is dedicated 100% to **local-first AI Coding Agent security**. Every release closes a concrete, real-world layer of the autonomous coding agent attack surface—with zero cloud dependencies and fail-closed defaults.

---

## Completed Foundation (`v0.1.0` – `v0.3.0`)

- **`v0.1.x`**: 12-agent repo poisoning scanner (`scan`), POSIX/Bash AST guardrail (`check`/`exec`/`hook`), stdio `mcp-proxy` with `tools/list` poisoning & SHA-256 rug-pull lock, Git `diff-gate`, tamper-evident SHA-256 audit ledger (`audit`/`verify`), SARIF 2.1.0 & GitHub Action.
- **`v0.2.0`**: AST constant propagation & hex/xxd/rev de-obfuscation, Workspace Jail, container/cloud/VCS rules, offline supply-chain typosquatting guard, real-time secret output redaction (`--redact`), `doctor --deep` (0–100 Host Score), 100-case Red-Team Eval.
- **`v0.3.0`**: Live multi-agent ANSI terminal monitor (`watch`), built-in security profiles (`balanced`/`strict`/`ci`) & `policy validate`, PowerShell guardrails, MCP cross-tool shadowing detection, on-demand npm/PyPI registry verifier (`--verify-registry`), 130-case Red-Team Eval (100% TPR / 0% FPR).

---

## Completed `v1.0.0` GA Milestones (`v0.1.0` – `v1.0.0`)

All 7 single-host defense layers and the frozen `v1` compatibility contract are **shipped and 6/6 cloud-verified**:

| Release | Security Layer | Core Deliverables (Shipped) | Verified Eval |
|---|---|---|---|
| **`v0.4.0`** ✅ | **Full Tool-Surface & Config Integrity** | Non-shell `Read`/`Write`/`Edit`/`WebFetch` SSRF/vault guards, **Monotonic Policy Merge**, `fencectl lock` / `--verify`, `fencectl policy test` | **160 cases** |
| **`v0.5.x`** ✅ | **OS Kernel Sandbox & Cloud Hardening** | Zero-Docker macOS Seatbelt + Linux `bwrap` / pure-Go Landlock LSM, isolated `TMPDIR`, vault read-denial, `--no-net`, POSIX `inet_aton` SSRF, DuneSlide `cwd`, ANSI-C decoding, Windows parity | **215 cases** |
| **`v0.6.0`** ✅ | **Stateful Defense, Env Poisoning & CBSE** | **Escalation Circuit-Breaker** (`fencectl unlock`), **Cross-Step Secret Taint Tracking**, Blast-Radius Write Burst Limiter, Shell env-var poisoning (`LD_PRELOAD`/`NODE_OPTIONS`/`BASH_ENV`), CBSE config confirmations | **230 cases** |
| **`v0.7.0`** ✅ | **Remote HTTP/SSE MCP & Response Firewall** | **Streamable HTTP/SSE MCP Proxy**, OAuth `WWW-Authenticate`/`Location` SSRF guard (`CVE-2025-6514`), server→client `sampling`/`elicitation` denial, indirect prompt-injection, CamoLeak (`CVE-2025-59145`), Mermaid/SVG XSS, raw `0x1b` ANSI/OSC 52 | **250 cases** |
| **`v0.8.0`** ✅ | **Egress Allowlist & Repo/CI Supply-Chain** | Loopback HTTP/HTTPS `CONNECT` **Egress Proxy** (`--allow-host` + anti-SSRF dialer, `--no-localhost`), Trail of Bits arg-injection pack (`go test -exec`, `rg --pre`, `find -exec`, `git -c`), `CursorJack` deep-link blocking, poisoned `.git/config` & nested bare repos, `package.json` lifecycle AST, `.github/workflows` `workflow input injection`, remote `$schema` | **275 cases** |
| **`v0.9.0`** ✅ | **Attestation, Replay & 4-Model Pentest (RC)** | **Ed25519 Signed Attestations** (`fencectl attest --pubkey`), **`fencectl policy replay`**, `docs/THREAT_MODEL.md`, `apiVersion: fencectl/v1`, **7 Go Native Fuzz Targets**, 4-Model Pre-1.0 Adversarial Audit (22 P0/P1/P2 fixes) & hot-path perf optimizations | **295 cases** |
| **`v1.0.0`** ✅ | **Production GA** | Frozen `v1` CLI/JSON/YAML/Lock/Attestation/Exit-Code contract, 5-platform static binaries (`8.3 MB`), 6/6 Cloud Security Lab GREEN | **295/295 · 100% TPR · 0% FPR** |

---

## Completed `v1.x` Post-GA Milestones (`v1.1.0` – `v1.3.0`)

Every post-`v1.0.0` milestone was built **refactor-first** and grounded in verified 2025–2026 real-world AI coding agent CVEs and developer adoption bottlenecks—keeping `fencectl` razor-sharp as a **single-binary, zero-cloud, local-first security foundation** without enterprise SaaS bloat:

| Release | Theme | Shipped & Cloud-Verified Deliverables | Verified Eval |
|---|---|---|---|
| **`v1.1.0`** ✅ | **Sandboxed MCP, 2026 CVE Hardening & Zero-Friction Adoption** | • **Architectural Refactor**: consolidated `Flock` + atomic writes into `internal/fsutil`, unified `sandbox.PrepareCommand` across CLI & MCP, modularized `policy/` (`rules_fs`/`rules_exec`/`rules_vcs_cloud`) and `cli/` (`cmd_guard`/`cmd_policy`/`cmd_audit`/`cmd_setup`), shared `redact.FindMatches`<br>• **`fencectl mcp-proxy --sandbox [--no-net \| --allow-host]`**: OS kernel confinement + bidirectional protocol firewall for untrusted local stdio MCP servers<br>• **2026 CVE Defense Pack**: blocked `dangerouslyDisableSandbox: true` (`CVE-2026-42074`) & `bypassPermissions`, rejected `\x00`/`%00`/control-char hostnames in `EgressProxy` & `WebFetch`, scanned `CLAUDE.md`/`AGENTS.md`/`SKILL.md`/`.mcp.json` for hardcoded plaintext secrets, extended CBSE to `Makefile`/`Justfile`/`pyproject.toml`/`setup.py`/`.devcontainer`<br>• **Zero-Friction UX**: `fencectl install --global`, `fencectl uninstall [--global]`, and monotonically protected `--shadow` / `mode: shadow` observe-only mode | **315/315 · 100% TPR · 0% FPR** |
| **`v1.2.0`** ✅ | **Zero-Secret Broker (`fencectl secret` + `--secret-broker`)** | • Pure-Go AES-256-GCM encrypted local vault (`~/.fencectl/secrets.vault` + `O_EXCL` `0600` `vault.key`) with `fencectl secret set\|list\|rm --env VAR --host domain`<br>• **`fencectl sandbox --secret-broker` & `exec --sandbox --secret-broker`**: strips real env vars, injects opaque per-session placeholders (`fencectl_secret_*`) + `FENCECTL_BROKER_URL` (`/https/<host>/...` zero-CA TLS gateway), dynamically swaps real secrets strictly on bound hosts inside `EgressProxy`, blocks cross-domain exfiltration (`403 secret-broker-host-mismatch`), and scrubs echoed secrets from responses | **330/330 · 100% TPR · 0% FPR** |
| **`v1.3.0`** ✅ | **Cross-Platform Kernel Parity & Multi-Agent Role Profiles** | • **Windows Native Process Sandbox (`windows-jobobject`)**: pure-Go Win32 Job Object (`KILL_ON_JOB_CLOSE`, `ActiveProcessLimit=64`, clipboard/UI restrictions, isolated `TEMP`, env scrubbing, `EgressProxy`/`--secret-broker` parity) — verified live on `windows-latest`<br>• **Linux `seccomp-bpf` Syscall Hardening (`amd64`/`arm64`)**: pure-Go cBPF filter with `AUDIT_ARCH` verification denying 16 host-escape syscalls (`ptrace`, `mount`, `bpf`, `kexec_load`, `init_module`, `unshare`, `setns`, `chroot`, `reboot`, etc.) with `EPERM`<br>• **Multi-Agent Least-Privilege Roles (`--role readonly \| reviewer \| coder`)**: monotonically protected subagent profiles across `hook`, `check`, `exec`, `sandbox`, and `mcp-proxy` | **345/345 · 100% TPR · 0% FPR** |

### Explicit Non-Goals (What We Intentionally Cut)
- **No Cloud SaaS / Central RBAC / OAuth Identity Hub**: stays 100% local-first single binary.
- **No Heavy MicroVM / Docker Orchestration**: stays 3ms daemon-free native OS confinement.
- **No Bloated Static Rule-Pack Catalogs or General Code-Review AI**: stays strictly focused on deterministic security boundaries.

---

## Scope Guardrails (What `fencectl` Will NOT Become)

To stay razor-sharp and trustworthy as security infrastructure, `fencectl` will **never**:
- Require a cloud account, telemetry upload, or LLM API key to enforce security;
- Expand into a general-purpose AI chat UI, model router, or non-security productivity suite;
- Ship unverified regex lists without red-team TPR/FPR proof.

---

## Versioning & Release Policy (SemVer Discipline)

- **Patch (`vX.Y.Z`)**: Bug fixes, false-positive tightening, urgent newly-disclosed agent/MCP CVE rules, CI/doc fixes. Zero breaking changes.
- **Minor (`vX.Y.0`)**: One cohesive, orthogonal security capability or defense layer, shipped with unit tests (`-race`) and expanded `fencectl eval` red-team cases maintaining **100% TPR / 0% FPR**.
- **Major (`v1.0.0`, and future `v2.0.0` only if needed)**:
  - **`v1.0.0` Graduation Gate**: All 7 single-host defense layers complete (`scan`, full-tool AST/semantics, OS kernel sandbox, stateful taint/circuit-breaker, bidirectional MCP proxy, egress allowlist, cryptographic attestation), Go Fuzz hardened (0 panics), 250+ red-team cases at 100% TPR / 0% FPR, and frozen `v1` CLI/JSON/YAML/Lock/Exit-Code compatibility contract.
  - **Future Major (`v2.0.0`)**: Only bumped if an architectural paradigm shift (e.g., multi-agent zero-secret broker / `fencectl/v2` policy schema) genuinely requires breaking `v1` contracts. Additive features remain on `v1.x`.

## Release Definition of Done (Every Version)

1. `go vet ./...` and `go test -race ./...` pass across all packages.
2. Built-in `fencectl eval` maintains **100.0% TPR / 0.0% FPR** with new cases covering the release's threat surface.
3. Self-dogfooding `fencectl scan .` reports **0 findings**.
4. GitHub Actions CI + 5-platform static release archives + `checksums.txt` succeed.
5. Release Notes, Homebrew Tap (`pineandpeat/homebrew-tap`), Go Module Proxy, and measured docs metrics stay strictly in sync.
