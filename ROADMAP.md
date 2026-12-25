# `fencectl` Security Roadmap (`v0.4.0` → `v1.0.0` & Beyond)

`fencectl` is dedicated 100% to **local-first AI Coding Agent security**. Every release closes a concrete, real-world layer of the autonomous coding agent attack surface—with zero cloud dependencies and fail-closed defaults.

---

## Completed Foundation (`v0.1.0` – `v0.3.0`)

- **`v0.1.x`**: 12-agent repo poisoning scanner (`scan`), POSIX/Bash AST guardrail (`check`/`exec`/`hook`), stdio `mcp-proxy` with `tools/list` poisoning & SHA-256 rug-pull lock, Git `diff-gate`, tamper-evident SHA-256 audit ledger (`audit`/`verify`), SARIF 2.1.0 & GitHub Action.
- **`v0.2.0`**: AST constant propagation & hex/xxd/rev de-obfuscation, Workspace Jail, container/cloud/VCS rules, offline supply-chain typosquatting guard, real-time secret output redaction (`--redact`), `doctor --deep` (0–100 Host Score), 100-case Red-Team Eval.
- **`v0.3.0`**: Live multi-agent ANSI terminal monitor (`watch`), built-in security profiles (`balanced`/`strict`/`ci`) & `policy validate`, PowerShell guardrails, MCP cross-tool shadowing detection, on-demand npm/PyPI registry verifier (`--verify-registry`), 130-case Red-Team Eval (100% TPR / 0% FPR).

---

## Path to `v1.0.0` (Defense-in-Depth Control Plane)

| Release | Security Layer | Core Deliverables | Target Eval Corpus |
|---|---|---|---|
| **`v0.4.0`** | **Full Tool-Surface & Config Integrity** | Non-shell native tool guards (`Read`/`Write`/`Edit`/`WebFetch` + SSRF/cloud metadata), **Monotonic Policy Merge** (repo `.fencectl.yaml` can never weaken `~/.fencectl/policy.yaml`), repo-level AI Config & Skill SHA-256 Lock (`fencectl lock` / `--verify`), declarative `fencectl policy test`, full-tool `fencectl install` hooks | **160+ cases** |
| **`v0.5.0`** | **OS Kernel Sandbox (`fencectl sandbox`)** | Zero-Docker kernel containment: **macOS Seatbelt (`sandbox-exec`)** dynamic SBPL profiles + **Linux Landlock LSM** (pure Go syscalls, rootless, fallback to `bwrap`), kernel-level read-deny on `~/.ssh`/`~/.aws`/`~/.gnupg`/`~/.kube`, workspace write-jail, `--no-net` isolation | **180+ cases** |
| **`v0.6.0`** | **Stateful Defense & Taint Tracking** | **Escalation Circuit-Breaker** (creative-retry auto-lockdown + `fencectl unlock`), **Cross-Step Secret Taint Tracking** (secret read → subsequent egress/MCP blocked), blast-radius mass-write limiter, live lockdown alerts in `fencectl watch` | **200+ cases** |
| **`v0.7.0`** | **MCP Security v2 & Output Injection Firewall** | **Streamable HTTP / SSE MCP Proxy**, **Indirect Prompt-Injection Output Firewall** on tool/resource responses (`tools/call`, `resources/read`, `prompts/get`) before LLM context ingestion, per-tool `--read-only` & argument schema/rate limits | **220+ cases** |
| **`v0.8.0`** | **Egress Firewall & Deep Escape Defense** | Local domain-allowlist HTTP/HTTPS CONNECT proxy (`sandbox --allow-host`, blocking `webhook.site`/ngrok/raw IP exfil), GTFOBins & `git -c core.sshCommand`/`fsmonitor`/`tar --checkpoint-action` deep escape pack, `package.json` `postinstall` & GitHub Actions workflow injection audit | **240+ cases** |
| **`v0.9.0`** | **Cryptographic Attestation & Fuzz Hardening (RC)** | **Ed25519 Signed Security Attestations** (`fencectl attest`), historical **`fencectl policy replay audit.jsonl`** simulator, Go native **Fuzz Testing** (`go test -fuzz`) across AST/MCP/YAML/Redactor, formal `docs/THREAT_MODEL.md`, `apiVersion: fencectl/v1` freeze | **260+ cases** |
| **`v1.0.0`** | **Production GA** | Frozen `v1` CLI/JSON/YAML/Lock/Exit-Code compatibility contract, reproducible signed release builds, full red-team & performance benchmark whitepaper | **260+ · Fuzz-verified** |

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

