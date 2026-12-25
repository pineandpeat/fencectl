<div align="center">

# 🛡️ fencectl

**AI コーディングエージェントのためのローカルファースト・セキュリティ制御プレーン & OS カーネルサンドボックス**

*OS カーネルサンドボックス & Egress プロキシ · 全ツール面 AST/環境変数/引数インジェクション防護 · 状態付き遮断器 & 秘密テイント追跡 · Stdio/HTTP/SSE MCP 防火壁 · 12 エージェント対応リポジトリスキャナー · Ed25519 署名証明 · 295 ケース紅隊ベンチマーク*

[![CI](https://img.shields.io/github/actions/workflow/status/pineandpeat/fencectl/ci.yml?style=flat-square&label=CI)](https://github.com/pineandpeat/fencectl/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/pineandpeat/fencectl?style=flat-square&color=2ea44f)](https://github.com/pineandpeat/fencectl/releases)
[![Red-Team Eval](https://img.shields.io/badge/Red--Team%20Eval-295%2F295%20%7C%20100%25%20TPR%20%7C%200%25%20FPR-brightgreen?style=flat-square)](#ベンチマーク性能)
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

## 主な 7 層防御アーキテクチャ（`v1.0.0` GA）

1. **OS カーネルサンドボックス & Egress ホワイトリストプロキシ（`fencectl sandbox`）**：macOS Seatbelt・Linux `bwrap` / 純 Go Landlock LSM により `~/.ssh`/`~/.aws`/`~/.gnupg`/`~/.kube`/Keychain 読取をカーネル拒否。`--no-net` および `--allow-host`（アンチ SSRF CONNECT プロキシ）対応。
2. **全ツール面 AST・環境変数・引数インジェクション防護（`hook` / `check` / `exec`）**：POSIX/Bash AST・定数伝播・ANSI-C 展開、`LD_PRELOAD`/`NODE_OPTIONS` 汚染、`go test -exec`/`rg --pre`/`find -exec`/`git -c`、PowerShell、非シェル `Read`/`Write`/`Edit`/`WebFetch`（DuneSlide `cwd`・CBSE 設定保護・`cursor://` 深層リンク・SSRF）を遮断。
3. **状態付き多段階防御（`unlock` / `watch`）**：エスカレーション遮断器（60 秒内 3 回 DENY で自動ロックダウン）、クロスステップ秘密テイント追跡、バースト書き込み制限。
4. **双方向 MCP 防火壁（Stdio + Streamable HTTP/SSE、`mcp-proxy`）**：厳格 JSON/バッチ検証、gzip 迂回防止、複数行 SSE 再構築、`sampling`/`elicitation` 遮断、OAuth SSRF 対策、応答プロンプトインジェクション/CamoLeak/ANSI-OSC 52 検出、SHA-256 ラグプル固定。
5. **12 生態リポジトリ・CI スキャナー & 整合性ロック（`scan` / `lock` / `diff-gate`）**：JSONC/BOM・Glassworm 変体選択符・`.git/config` 汚染・`package.json` ライフサイクル・`.github/workflows` Clinejection を監査。
6. **暗号署名付き監査証明 & ポリシー再生（`attest --pubkey` / `policy replay` / `verify`）**：O(1) SHA-256 ハッシュ連鎖台帳、Ed25519 署名証明、過去ログのポリシー再生。

---

## ベンチマーク性能

**Cloud Linux (AMD EPYC) / Apple M4 Pro** 実測値（Go 1.24+、静的バイナリ **`8.3 MB`**）：

| 計測項目 | レイテンシ（中央値） | スループット / 結果 |
|---|---:|---|
| 正常コマンド AST 評価（プロセス内） | **8.98 µs / 2.96 µs** | **111k–338k ops/sec**（59 allocs） |
| `fencectl check` コールドスタート | **3.78 ms / 3.5 ms** | Python 空起動の **3.9 倍** / Node の **6.5 倍高速** |
| 内蔵 295 ケース紅隊ベンチマーク（`fencectl eval`） | **42.3 ms（全体）** | **100.0% TPR（212/212）・0.0% FPR（0/83）** |

詳細は英語版 [README.md](../README.md) および [ROADMAP.md](../ROADMAP.md) をご覧ください。
