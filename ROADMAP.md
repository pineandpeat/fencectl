# `fencectl` Security Roadmap (`v0.4.0` → `v1.0.0` & Beyond)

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
| **`v0.8.0`** ✅ | **Egress Allowlist & Repo/CI Supply-Chain** | Loopback HTTP/HTTPS `CONNECT` **Egress Proxy** (`--allow-host` + anti-SSRF dialer, `--no-localhost`), Trail of Bits arg-injection pack (`go test -exec`, `rg --pre`, `find -exec`, `git -c`), `CursorJack` deep-link blocking, poisoned `.git/config` & nested bare repos, `package.json` lifecycle AST, `.github/workflows` `Clinejection`, remote `$schema` | **275 cases** |
| **`v0.9.0`** ✅ | **Attestation, Replay & 4-Model Pentest (RC)** | **Ed25519 Signed Attestations** (`fencectl attest --pubkey`), **`fencectl policy replay`**, `docs/THREAT_MODEL.md`, `apiVersion: fencectl/v1`, **7 Go Native Fuzz Targets**, 4-Model Pre-1.0 Adversarial Audit (22 P0/P1/P2 fixes) & hot-path perf optimizations | **295 cases** |
| **`v1.0.0`** ✅ | **Production GA** | Frozen `v1` CLI/JSON/YAML/Lock/Attestation/Exit-Code contract, 5-platform static binaries (`8.3 MB`), 6/6 Cloud Security Lab GREEN | **295/295 · 100% TPR · 0% FPR** |

---

## Post-`v1.0.0` Evolution (`v1.x` & Architectural Next-Gen)

1. **Community Security Rule Packs (`fencectl pack`)**: Versioned, auditable rule bundles for cloud stacks (AWS/GCP/Azure/Kubernetes/Terraform), enterprise compliance, and emerging agent CVE regressions—still 100% local and deterministic.
2. **IDE & Team CI Integrations**: First-class GitHub Code Scanning / GitLab / Buildkite templates, PR security provenance comments backed by `fencectl attest`, and lightweight status integration for VS Code / T3 Code / Antigravity / Claude Code.
3. **Cross-Platform Kernel Parity**: Deepening Windows AppContainer / Job Object sandboxing alongside macOS Seatbelt and Linux Landlock, plus optional eBPF audit collectors for self-hosted CI runners.
4. **Open Benchmark Standard**: Publishing the `fencectl` adversarial red-team corpus as an open, reproducible benchmark for evaluating any AI coding agent guardrail.
5. **Next-Gen Multi-Agent Zero-Trust (Future Major Milestone, only when warranted)**:
   - **Zero-Secret Broker**: Placeholder tokens in agent environments with real credentials injected strictly at the local egress proxy for allowlisted hosts, keeping raw secrets out of LLM context entirely.
   - **Multi-Agent Capability Isolation**: Distinct least-privilege boundaries across parallel agents (`researcher`, `coder`, `reviewer`, `releaser`) to stop cross-agent privilege escalation.
   - **Optional Local Control Daemon (`fencectld`)**: Unified cross-session taint tracking, live policy hot-reload, and SIEM/OpenTelemetry audit export—still 100% local-first and MIT open-source at the core.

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

