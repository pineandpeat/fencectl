# Changelog

All notable changes to `fencectl` are documented here. See [ROADMAP.md](ROADMAP.md) for upcoming milestones (`v0.6.0` → `v1.0.0`).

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
