<div align="center">

# 🛡️ fencectl

**AI コーディングエージェントのためのローカルファースト・セキュリティ制御プレーン & OS カーネルサンドボックス**

*全 OS カーネルサンドボックス（macOS Seatbelt・Linux bwrap/Landlock+seccomp-bpf・Windows Job Object）· ゼロ秘密ブローカー · サンドボックス化 MCP 防火壁 · マルチエージェント役割制御 · 12 生態スキャナー · 345 ケース紅隊ベンチマーク*

[![CI](https://img.shields.io/github/actions/workflow/status/pineandpeat/fencectl/ci.yml?style=flat-square&label=CI)](https://github.com/pineandpeat/fencectl/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/pineandpeat/fencectl?style=flat-square&color=2ea44f)](https://github.com/pineandpeat/fencectl/releases)
[![Red-Team Eval](https://img.shields.io/badge/Red--Team%20Eval-345%2F345%20%7C%20100%25%20TPR%20%7C%200%25%20FPR-brightgreen?style=flat-square)](#ベンチマーク性能)
[![Binary Size](https://img.shields.io/badge/Static%20Binary-8.3%20MB-blueviolet?style=flat-square)](#ベンチマーク性能)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](../LICENSE)

[**English**](../README.md) · [**简体中文**](README.zh-CN.md) · [**日本語**](README.ja.md) · [**Threat Model**](THREAT_MODEL.md) · [**Security Eval**](SECURITY_EVAL.md) · [**Roadmap**](../ROADMAP.md)

<br/>

<img src="demo.svg" alt="fencectl v1.0.0 ターミナルデモ" width="880" />

</div>

---

## ⚡ 30 秒クイックスタート

```bash
# 1. インストール（macOS / Linux — 7.6 MB 静的単一バイナリ・依存ゼロ）
brew install pineandpeat/tap/fencectl

# 2. 全ツール面フック（Bash/Read/Write/Edit/WebFetch）と Git pre-commit ゲートを一括導入
fencectl install all

# 3. 外部リポジトリを開く前に設定・フック・不可視 Unicode を 2ms でスキャン
fencectl scan .

# 4. Docker 不要の OS カーネルサンドボックスでスクリプトを実行（~/.ssh 読取禁止 & ネットワーク遮断）
fencectl sandbox --no-net -- npm test
```

---

## 主な 7 層防御アーキテクチャ（`v1.3.0`）

1. **全 OS カーネルサンドボックス・`seccomp-bpf`・ゼロ秘密ブローカー（`sandbox` / `secret`）**：macOS Seatbelt・Linux `bwrap` / 純 Go Landlock LSM + `seccomp-bpf`（16 危険システムコール拒否）・Windows Win32 Job Object（`KILL_ON_JOB_CLOSE` + クリップボード/UI 制限）に対応。AES-256-GCM 秘密ボールトと `--secret-broker` により生の API キーを子プロセスへ渡さず許可ドメインのみ代理注入・応答洗浄。
2. **全ツール面 AST・CVE-2026 防護・マルチエージェント役割制御（`hook` / `check` / `exec`）**：`dangerouslyDisableSandbox`（`CVE-2026-42074`）、ヌルバイトホスト詐称、CBSE ビルド設定、および `--role readonly|reviewer|coder`・`--shadow` 観察モード・`install --global` / `uninstall` を実装。
3. **状態付き多段階防御（`unlock` / `watch`）**：エスカレーション遮断器（60 秒内 3 回 DENY で自動ロックダウン）、クロスステップ秘密テイント追跡、バースト書き込み制限。
4. **サンドボックス対応 双方向 MCP 防火壁（`mcp-proxy --sandbox` / `--upstream`）**：ローカル stdio MCP サーバの OS カーネル隔離と HTTP/SSE 応答スキャン・`sampling`/`elicitation` 遮断・OAuth SSRF 対策・SHA-256 ラグプル固定を統合。
5. **12 生態リポジトリ・CI スキャナー & 整合性ロック（`scan` / `lock` / `diff-gate`）**：`CLAUDE.md`/`.mcp.json` の平文秘密検出、JSONC/BOM、Glassworm 変体選択符、`.git/config` 汚染、`package.json` ライフサイクル、`.github/workflows` Clinejection を監査。
6. **暗号署名付き監査証明 & ポリシー再生（`attest --pubkey` / `policy replay` / `verify`）**：O(1) SHA-256 ハッシュ連鎖台帳、Ed25519 署名証明、過去ログのポリシー再生。

---

## ベンチマーク性能

**Cloud Linux (AMD EPYC) / Windows Cloud VM / Apple M4 Pro** 実測値（Go 1.24+）：

| 計測項目 | レイテンシ（中央値） | スループット / 結果 |
|---|---:|---|
| 正常コマンド AST 評価（プロセス内） | **8.42 µs / 2.96 µs** | **118k–338k ops/sec**（59 allocs） |
| `fencectl check` コールドスタート | **3.78 ms / 3.5 ms** | Python 空起動の **3.9 倍** / Node の **6.5 倍高速** |
| 内蔵 345 ケース紅隊ベンチマーク（`fencectl eval`） | **127.4 ms（全体）** | **100.0% TPR（249/249）・0.0% FPR（0/96）** |

詳細は英語版 [README.md](../README.md) および [ROADMAP.md](../ROADMAP.md) をご覧ください。
