<div align="center">

# 🛡️ fencectl

**AI コーディングエージェントのためのローカルファースト・セキュリティ制御プレーン & OS カーネルサンドボックス**

*OS カーネルサンドボックス（macOS Seatbelt / Linux bwrap+Landlock）· 全ツール面 AST & SSRF ガードレール · 12 エージェント対応リポジトリスキャナー · MCP 防火壁 & ラグプル対策 · Git Diff ゲート · 180 ケース紅隊ベンチマーク*

[![CI](https://img.shields.io/github/actions/workflow/status/pineandpeat/fencectl/ci.yml?style=flat-square&label=CI)](https://github.com/pineandpeat/fencectl/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/pineandpeat/fencectl?style=flat-square&color=2ea44f)](https://github.com/pineandpeat/fencectl/releases)
[![Red-Team Eval](https://img.shields.io/badge/Red--Team%20Eval-180%2F180%20%7C%20100%25%20TPR%20%7C%200%25%20FPR-brightgreen?style=flat-square)](#ベンチマーク性能)
[![Binary Size](https://img.shields.io/badge/Static%20Binary-7.6%20MB-blueviolet?style=flat-square)](#ベンチマーク性能)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](../LICENSE)

[**English**](../README.md) · [**简体中文**](README.zh-CN.md) · [**日本語**](README.ja.md) · [**Roadmap (`v0.6 → v1.0`)**](../ROADMAP.md)

<br/>

<img src="demo.svg" alt="fencectl v0.5.0 ターミナルデモ" width="880" />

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

## 主な防御レイヤー（`v0.5.0`）

1. **OS カーネルサンドボックス（`fencectl sandbox`）**：macOS Seatbelt（`sandbox-exec`）および Linux `bwrap` / 純 Go Landlock LSM により、書き込みを `workspace_root` と一時専用 `TMPDIR` に厳格制限し、`~/.ssh`・`~/.aws`・`~/.gnupg`・`~/.kube`・Keychain の読み取りをカーネルレベルで拒否します（`--no-net` で外部通信およびローカルプロキシ経由の抜け道も遮断）。
2. **全ツール面 AST & SSRF ガードレール（`hook` / `check` / `exec`）**：`mvdan.cc/sh/v3` による POSIX/Bash AST 解析、PowerShell 対策に加え、`Read`/`Write`/`Edit`/`WebFetch` での認証情報読み取り・設定ファイル自己改ざん・クラウドメタデータ SSRF（`169.254.169.254` 等）を遮断。
3. **単調増加ポリシー統合 & 整合性ロック（`policy` / `lock`）**：リポジトリの `.fencectl.yaml` がグローバル `~/.fencectl/policy.yaml` を弱体化することを防ぎ、`fencectl lock --verify` で全 12 エージェントの `AGENTS.md` / `SKILL.md` / フック改ざんを検出。
4. **MCP セキュリティプロキシ & Git Diff ゲート（`mcp-proxy` / `diff-gate`）**：`tools/list` のツール汚染・クロスツール乗っ取り・SHA-256 ラグプル対策、出力からの秘密情報自動マスキング、コミット前の `.skip` / `@ts-ignore` / TLS 無効化検出。

---

## ベンチマーク性能

**Apple M4 Pro (`darwin/arm64`)** での実測値（Go 1.24+、静的バイナリ **`7.6 MB`**）：

| 計測項目 | レイテンシ（中央値） | スループット / 結果 |
|---|---:|---|
| 正常コマンド AST 評価（プロセス内） | **2.96 µs / op** | **約 338,000 ops/sec** |
| ネストされた攻撃パイプライン AST 評価 | **12.02 µs / op** | **約 83,000 ops/sec** |
| `fencectl check` サブプロセス・コールドスタート | **3.5 ms** | Python 空起動（13.6 ms）の **3.9 倍高速** / Node（22.8 ms）の **6.5 倍高速** |
| 内蔵 180 ケース紅隊ベンチマーク（`fencectl eval`） | **1.82 ms（全体）** | **100.0% TPR（120/120）・0.0% FPR（0/60）** |

詳細は英語版 [README.md](../README.md) および [ROADMAP.md](../ROADMAP.md) をご覧ください。
