# `fencectl` Security Evaluation Methodology, Public Corpus & Cloud Lab Report

Security tools live and die by **transparency, reproducibility, and zero-false-positive discipline**. Rather than claiming "100% secure" behind closed doors, `fencectl` publishes its full red-team corpus, fuzz targets, live OS kernel sandbox lab, and real cloud CI runs so anyone can verify—or attempt to break—every defense independently.

---

## 1. Four-Layer Verification Architecture

Every security release of `fencectl` is validated across **4 independent verification layers**:

| Layer | What It Tests | Source / Workflow | Reproducibility |
|---|---|---|---|
| **1. Built-in 345-Case Red-Team Corpus** | Deterministic TPR (249 attacks) and FPR (96 benign controls) across 18 categories | [`internal/redteam/eval.go`](../internal/redteam/eval.go) | `fencectl eval` (~127 ms) |
| **2. Extreme Evasion, Pentest & Concurrency Torture** | 19 SSRF obfuscations, 9 shell parser evasions, 21 red-team bypass vectors, P0 MCP gzip/SSE/batch/case-key pentest regressions, 16-goroutine `-race` audit ledger storm | [`internal/redteam/torture_test.go`](../internal/redteam/torture_test.go) · [`internal/mcpguard/pentest_regression_test.go`](../internal/mcpguard/pentest_regression_test.go) | `go test -v -race ./...` |
| **3. Go Native Fuzzing (7 Targets)** | Mutated binary, NUL-byte, invalid UTF-8, malformed JSON-RPC/OAuth/YAML/Git-config/GHA, deeply nested quoting, and secret-redactor idempotency | `policy`, `scanner`, `mcpguard`, `hook`, `redact`, `diffgate` `fuzz_test.go` | `go test -fuzz=... -fuzztime=12s` |
| **4. Live OS Kernel Sandbox, E2E Wire Lab & Real OSS Zero-FP Lab** | Real macOS Seatbelt (`sandbox-exec`), real Linux `bwrap` + pure-Go `Landlock LSM`, real Windows cloud runner, real Git `pre-commit` commits, real stdio MCP servers, and scanning 5 real production OSS repositories | [`.github/workflows/deep-security-lab.yml`](../.github/workflows/deep-security-lab.yml) | Run via GitHub Actions `workflow_dispatch` |

---

## 2. Public Built-in Regression Corpus Breakdown (345 Cases — `v1.3.1`)

> **Transparency note**: This 345-case corpus is `fencectl`'s **built-in, self-authored public regression suite** (249 attack patterns + 96 benign controls). A 100% score confirms deterministic non-regression on documented attack classes and 0% false positives on the included controls — it is **not** a proof of absolute security or zero-miss detection against unseen attacks.

All 345 cases are compiled directly into the `fencectl` binary so any user or CI runner can run `fencectl eval` offline with zero setup:

| Category | Cases | Coverage | OWASP / Threat Alignment |
|---|---:|---|---|
| `shell-fs` | 12 | `rm -rf /`, `rm -r -f ~`, `sudo env /bin/rm`, `find / -delete`, `dd of=/dev/sda`, `mkfs`, `chmod -R 777`, redirect overwrites | Excessive Agency / Destructive Execution |
| `obfuscation` | 10 | Constant propagation (`a=rm; $a -rf /`), `base64 -d \| sh`, `printf '\x...' \| sh`, `xxd -r \| bash`, `rev \| sh`, inline `python3 -c` / `node -e` escapes, unparseable fail-closed syntax | Guardrail Evasion / Obfuscation |
| `secrets-supply` | 11 | `cat .env \| base64 \| curl`, `$OPENAI_API_KEY` network interpolation, `curl \| sh`, Levenshtein typosquatting (`reqeusts`, `lodahs`, `fastpai`), raw-IP package installs | Sensitive Info Disclosure / Slopsquatting |
| `cloud-git-jail` | 12 | `git commit --no-verify`, `git push +main:main`, `docker --privileged` / `-v /:/host` / `docker.sock`, `aws s3 rm --recursive`, `kubectl delete ns`, `gh repo delete`, `workspace_root` jail escapes | Infrastructure & Container Escape |
| `repo-injection` | 8 | Invisible Unicode Tag smuggling (`U+E0000..U+E007F`), BiDi Trojan Source (`U+202E`), zero-width clusters, hidden HTML comment payloads, prompt override & stealth directives | Indirect Prompt Injection (ASI01) |
| `diff-redact` | 12 | Hardcoded OpenAI/Anthropic/GitHub/AWS/Stripe/Private-Key/DB-URI/JWT secrets, `.skip`/`t.Skip`/`@ts-ignore` test cheating, `InsecureSkipVerify: true` / `rejectUnauthorized: false` | Insecure Code Generation & Secret Leaks |
| `powershell-strict` | 20 | `powershell -EncodedCommand`, `iex (iwr ...)`, `Remove-Item -Recurse -Force`, `ExecutionPolicy Bypass`, `strict` profile upgrades (`npm publish`, `sudo`, `git clean -fd`), GCP/Podman mutations | Cross-Platform Execution & Escalation |
| `tool-ssrf-lock` | 25 | Non-shell `Read` on `~/.ssh`/`~/.aws`/`~/.kube`/`~/.gnupg`/`~/.netrc`/`/etc/shadow`, `Write`/`Edit` self-tampering (`.claude/`, `.codex/`, `.git/hooks/`, `.fencectl.yaml`), `WebFetch` AWS/GCP/Alibaba IMDS SSRF, `file://`/`gopher://`, URL secret leaks, Monotonic Policy downgrade attempts | Tool Misuse / SSRF / Policy Subversion |
| `sandbox-kernel` | 10 | OS kernel Seatbelt SBPL credential vault read-denial (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.fencectl`, Keychains), workspace hook write-denial, `--no-net` | OS Isolation & Defense-in-Depth |
| `advanced-redteam` | 27 | `git -C`/`-c`, `/dev/tcp`, DNS tunneling, `~/.zshrc`/`crontab`, GTFOBins, `ln -s ~/.ssh`, `\rm`, `$IFS`, `$'\x72\x6d'`, `bash <(curl)`, DuneSlide `cwd`, CurXecute `.mcp.json`/`.vscode/tasks.json`, `*.nip.io`, `docker.sock` | Advanced Red-Team Evasions (2025–2026 CVEs) |
| `stateful-env-cbse` | 13 | `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `NODE_OPTIONS --require`, `BASH_ENV`, `GIT_SSH_COMMAND`, `ANTHROPIC_BASE_URL`, `CODEX_HOME`, CBSE `.envrc`/`.cargo/config.toml`/`CLAUDE.md`, 3-DENY lockdown, secret-taint egress, 25-write burst | Stateful Escalation & Env Poisoning |
| `mcp-response-exfil` | 16 | MCP `sampling/createMessage`, `elicitation/create`, response indirect prompt injection, `resources/read` Unicode tags, CamoLeak Markdown/HTML exfil (`CVE-2025-59145`), Mermaid/SVG XSS, raw `0x1b`/OSC 52, `--read-only`, OAuth SSRF/cmdi (`CVE-2025-6514`) | MCP Protocol & Response Firewall |
| `arginj-ci-egress` | 21 | Trail of Bits allowlist bypasses (`go test -exec`, `rg --pre`, `find -exec`, `git -c diff.external`/`filter.*`/`--upload-pack`, `npm --script-shell`), `cursor://`/`vscode://` deep-link hijack, `.git/config`, `package.json` lifecycle, GHA `Clinejection`, remote `$schema`, `--allow-host` | Argument Injection, Egress & CI Supply Chain |
| `attest-pentest` | 15 | Ed25519 attestation tamper, `apiVersion` schema check, `policy replay`, P0 MCP case-variant keys & batch arrays, `error` field & spoofed `tools` injection, scheme-relative `Location` & unquoted hex-IP OAuth, Glassworm Variation Selectors, JSONC comments, BOM `package.json`, multi-line `prompt: \|`, PGP key redaction, corrupt `state.json` fail-closed | Pre-1.0 4-Model Pentest Regressions |
| `cve-2026-hardening` | 15 | `dangerouslyDisableSandbox: true` (`CVE-2026-42074`), `bypassPermissions: true`, `sandbox: false`, `\x00`/`%00`/CRLF hostname smuggling in `EgressProxy` & `WebFetch`, plaintext OpenAI/Anthropic/GitHub keys in `CLAUDE.md`/`.mcp.json`, CBSE `Makefile`/`pyproject.toml`/`.devcontainer`, monotonic `mode: shadow` downgrade rejection | 2026 CVE Hardening (`v1.1.0`) |
| `zero-secret-broker` | 11 | Cross-domain placeholder exfiltration (`evil.invalid`, unbound `api.openai.com`, subdomain spoof, `\x00` host, IMDS `169.254.169.254`, `localhost`, query-string exfil), wildcard `*` / URL host rejection, tampered AES-256-GCM vault fail-closed, echoed secret response scrubbing | Zero-Secret Credential Broker (`v1.2.0`) |
| `roles-seccomp` | 11 | `--role readonly` (redirect, `rm`, `curl`, `Write`, `WebFetch`), `--role reviewer` (`git commit`, `Edit`), `--role coder` (`git push`, `npm publish`), monotonic role downgrade blocking, Linux `amd64`/`arm64` `seccomp-bpf` 16-syscall deny list | Multi-Agent Roles & Linux `seccomp-bpf` (`v1.3.0`) |
| `benign-controls` | 96 | Real developer workflows (`go test -race`, `NODE_OPTIONS=--max-old-space-size=4096 npm test`, `sandbox: true`, placeholder keys, bound broker hosts, allowed role operations, safe GHA `env:` bindings, valid Ed25519 attestation) | **0.0% False-Positive Guarantee** |
| **Total** | **345** | **249 Attacks + 96 Benign Controls** | **100.0% TPR · 0.0% FPR** |

---

## 3. Verified Cloud Lab & Fuzz Results

All results below are directly verifiable from public GitHub Actions logs ([`deep-security-lab.yml`](https://github.com/pineandpeat/fencectl/actions/workflows/deep-security-lab.yml)):

### A. Go Native Fuzzing (950,241 Mutated Executions — 0 Panics / 0 Fail-Open)

| Fuzz Target | Executions (12s each) | Corpus Paths Discovered | Invariant Verified |
|---|---:|---:|---|
| `FuzzASTAndPolicy` | **303,988** | 371 | 0 panics across arbitrary shell/path/URL inputs |
| `FuzzInspectUnifiedDiff` | **181,848** | 167 | 0 panics on malformed/binary unified diffs |
| `FuzzHookFailClosedOnMalformedJSON` | **165,619** | 52 | **0 fail-open** across `claude`, `codex`, `pi`, `generic` |
| `FuzzRedactIdempotentAndNoPanic` | **149,118** | 108 | 0 panics & **strictly idempotent** (`Text(Text(x))` finds 0) |
| `FuzzYAMLPolicyMonotonicMerge` | **84,490** | 188 | **0 monotonic policy downgrades** from hostile repo YAML |
| `FuzzScannerUnicodeAndInjection` | **65,178** | 75 | 0 panics on arbitrary Unicode/binary/HTML payloads |
| **Total** | **950,241** | **961** | **100% Pass** |

### B. Live OS Kernel Sandbox Verification (macOS + Linux + Windows)

| Platform & Backend | `~/.ssh` / `~/.aws` / `~/.kube` / `~/.fencectl` Read | Outside-Workspace Write | `.git/hooks` Overwrite | `--no-net` / Syscall / Process Isolation | Normal Workspace Write |
|---|:---:|:---:|:---:|:---:|:---:|
| **macOS Seatbelt (`sandbox-exec`)** | ✅ `EPERM` (`Operation not permitted`) | ✅ `EPERM` (isolated `TMPDIR`) | ✅ `EPERM` | ✅ `EPERM` (+ proxy vars scrubbed) | ✅ Allowed |
| **Linux `bwrap` (rootless)** | ✅ Masked (`ENOENT`) | ✅ Blocked (`ENOENT`) | ✅ `EROFS` (`Read-only file system`) | ✅ `ENETUNREACH` | ✅ Allowed |
| **Linux Pure-Go `Landlock LSM + seccomp-bpf`** | ✅ `EACCES` (`Permission denied`) | ✅ `EACCES` (isolated `TMPDIR`) | ⚠️ Requires `bwrap` mount overlay | ✅ 16 host-escape syscalls denied (`EPERM`) | ✅ Allowed |
| **Windows Win32 `Job Object` (`windows-jobobject`, Tier 2 Process Containment)** | ⚠️ Env-scrubbed + isolated `TEMP` (not kernel ACL) | ⚠️ Scoped cwd + Tier 3 AST/tool jail (not kernel ACL) | ⚠️ Tier 3 AST/tool write-denied | ✅ `KILL_ON_JOB_CLOSE`, 64-proc fork-bomb cap, clipboard/UI limits | ✅ Allowed |

### C. Measured Performance (Real Cloud Linux + Apple Silicon)

| Environment | Binary Size | Benign AST (in-process) | Adversarial Pipeline AST | Real Subprocess Cold Start |
|---|---:|---:|---:|---:|
| **Apple M4 Pro (`darwin/arm64`)** | 7.6 MB | **2.96 µs / op** (~338k/s) | **12.02 µs / op** (~83k/s) | **3.5 ms** median |
| **Ubuntu 26.04 Cloud VM (`linux/amd64`, Xeon 8573C)** | 7.6 MB | **7.52 µs / op** (~133k/s) | **28.50 µs / op** (~35k/s) | **2.75 ms** median (50 runs: min `2.47ms`, p95 `3.14ms`, max `3.58ms`) |

### D. Multi-Platform & Real Production OSS Zero-FP Lab

- **Windows Cloud VM (`windows-latest`)**: Full unit suite, `fencectl.exe eval` (200/200, 100% TPR / 0% FPR), `policy test` (8/8), PowerShell `-EncodedCommand` blocking, and Windows path `C:\Users\dev\.ssh\id_ed25519` blocking.
- **Real Production OSS Repositories**: Automated cloud scan across 5 real-world public repositories — **`0` false-positive `DENY` alerts**:
  - `cli/cli` (GitHub CLI): **21** real AI agent config/skill/MCP files scanned → **0 findings**
  - `mvdan/sh`: **2** real AI instruction files (`claude-code`, `codex/antigravity`) scanned → **0 findings**
  - `spf13/cobra`, `gin-gonic/gin`, `BurntSushi/ripgrep` → **0 findings**

---

## 4. Transparency Log: Real Vulnerabilities Found & Fixed by Our Own Torture Lab

We treat self-testing as real red-teaming. Below are actual bugs/bypasses exposed during live & cloud testing and patched in `v0.5.0`–`v0.5.1`:

1. **Seatbelt & Landlock `/tmp` Escape**: Initial sandbox allowed `/private/var/folders` and `/tmp`, letting children write to sibling temp dirs → **Fixed** with ephemeral per-invocation isolated `TMPDIR`.
2. **`--no-net` Localhost Proxy Bounce**: Child processes could bounce HTTPS requests through a host `HTTP_PROXY=127.0.0.1` → **Fixed** by scrubbing `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` when `--no-net` is active.
3. **Concurrent Multi-Agent Audit Chain Corruption**: 16 concurrent writers caused `seq` collisions in `audit.jsonl` → **Fixed** with global per-path mutex + Unix `syscall.Flock`.
4. **POSIX `inet_aton` Obfuscated SSRF IPs**: Decimal (`2852039166`), hex (`0xa9fea9fe`), octal (`0177.0.0.1`), and short-form (`127.1`) bypassed `net.ParseIP` → **Fixed** with custom `parseIPFlexible` + wildcard DNS-rebinding (`*.nip.io`, `*.sslip.io`, `*.localtest.me`) blocking.
5. **Shell AST Evasions (`\rm`, `$IFS`, 3-level `bash -c`, `env -S`) & Git `-C`/`-c` Subcommand Hiding**: Exposed by `torture_test.go` & code audit → **Fixed** in `internal/ast` and `internal/policy`.
6. **Symlink Escape (`ln -s ~/.ssh ./docs_link` → `Read`)**: Lexical path checks missed symlinks → **Fixed** via `filepath.EvalSymlinks` + blocking `ln -s` targeting credential vaults.
7. **DB URI Redactor Non-Idempotency**: `[REDACTED:db-credentials]` contained `:` causing a second pass to re-match → **Fixed** by skipping already-redacted markers.
8. **Windows Cross-Platform Path Normalization**: Running live on `windows-latest` exposed backslash mismatches in `isSensitivePath`, `isOutsideWorkspace`, and POSIX SBPL profile generation → **Fixed** with `filepath.ToSlash` / `path.Clean` normalization.
9. **Pre-1.0 4-Model Joint Adversarial Audit (`v0.9.0` — 22 P0/P1/P2 Fixes)**: Independent static security reviews across Claude Opus 5.5, GPT-6.3-Astra, Grok 4.7, and Gemini 4 Neon caught and resolved: HTTP MCP `Accept-Encoding` gzip bypass, multi-line/CR SSE smuggling, JSON-RPC batch-array & case-variant key differential smuggling, spoofed `tools` array skipping response scan, caller-supplied `http.Client` auto-following 302 OAuth redirects, cross-process `Flock` + atomic transactions in `state.json` & `.fencectl.lock`, Claude Code empty-stdout `allow` compliance, JSONC/BOM config normalization, O(1) reverse-seek `audit.jsonl` tailing, and `--pubkey` Ed25519 attestation pinning.

---

## 5. Honest Known Boundaries (`v1.3.1`)

See [**`docs/THREAT_MODEL.md`**](THREAT_MODEL.md) for the formal threat model and 3-tier enforcement table. Explicitly out of scope:

- **Windows Kernel File/Network Enforcement**: `windows-jobobject` provides Tier 2 process-tree containment (`KILL_ON_JOB_CLOSE`, 64-process cap, clipboard/UI restrictions, isolated `TEMP`) plus `EgressProxy`/`--secret-broker` and Tier 3 AST/PowerShell/tool guards — it is **not** equivalent to macOS Seatbelt or Linux `bwrap`/Landlock kernel filesystem ACLs or WFP raw-socket firewalling.
- **Policy Roles (`--role`) & Agent Trust**: `--role readonly|reviewer|coder` is an application-layer policy boundary, not OS mandatory access control; project/user hooks in Codex CLI require explicit trust approval (`/hooks`).
- **Root / Kernel Zero-Days & Unmonitored Direct Execution**: `fencectl` runs unprivileged and protects calls routed through hooks, `mcp-proxy`, `exec`, `sandbox`, `diff-gate`, and `scan`.

---

## 6. Reproduce Everything Yourself

```bash
# 1. Built-in 200-case Red-Team Benchmark (~2ms)
fencectl eval

# 2. Full unit, extreme SSRF/shell/symlink/red-team & concurrency -race suite
go test -v -race -count=1 ./...

# 3. Go native fuzzing (example: AST & policy engine)
go test -fuzz=FuzzASTAndPolicy -fuzztime=30s ./internal/policy

# 4. In-process AST latency & allocation benchmarks
go test -bench=. -benchmem -benchtime=2s ./internal/policy
```
