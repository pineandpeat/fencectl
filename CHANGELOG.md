# Changelog

All notable changes to `fencectl` are documented here. See [ROADMAP.md](ROADMAP.md) for upcoming milestones (`v0.6.0` → `v1.0.0`).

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
