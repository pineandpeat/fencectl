<div align="center">

# 🛡️ fencectl

**AI コーディングエージェントのためのローカルファースト・セキュリティ制御プレーン**

*POSIX/Bash AST ガードレール · 12 エージェント対応リポジトリ汚染スキャナー · MCP ツール汚染 & SHA-256 ラグプル対策プロキシ · Git Diff ゲート · 改ざん検知監査ログ · SARIF 2.1.0*

[![CI](https://github.com/pineandpeat/fencectl/actions/workflows/ci.yml/badge.svg)](https://github.com/pineandpeat/fencectl/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/pineandpeat/fencectl?color=2ea44f)](https://github.com/pineandpeat/fencectl/releases)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Binary Size](https://img.shields.io/badge/Static%20Binary-7.4%20MB-blueviolet)](#ベンチマーク性能)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../LICENSE)

[**English**](../README.md) · [**简体中文**](README.zh-CN.md) · [**日本語**](README.ja.md)

<br/>

<img src="demo.svg" alt="fencectl ターミナルデモ" width="880" />

</div>

---

## `fencectl` が解決する課題

**Claude Code、OpenAI Codex CLI、Gemini CLI、Antigravity、Pi、T3 Code、Cursor、Windsurf、Copilot、OpenCode、Cline/Roo、Grok/Aider** などの自律型 AI コーディングエージェントは、ユーザーと同じ OS 権限でコマンドやツールを実行します。`CLAUDE.md` や正規表現ベースのフックだけでは、以下の 4 つの実運用リスクを防ぎきれません。

1. **リポジトリ開封時の RCE・設定汚染**：クローン直後の `.claude/settings.json` / `.codex/hooks.json` / `.pi/extensions/` に潜む `SessionStart` フック実行、`OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` の乗っ取り、`AGENTS.md` や `SKILL.md` に埋め込まれた不可視 Unicode Tag ステガノグラフィ（`U+E0000..U+E007F`）。
2. **エージェントによる自律的バイパス**：`rm -rf` が拒否されると、エージェントは `sudo env rm --recursive --force` → `find / -delete` → `python3 -c "import shutil; shutil.rmtree(...)"` と自動的に回避手段を試みます。正規表現ブラックリストではバイパスを見逃しつつ、`echo "never run rm -rf /"` を誤検知してしまいます。
3. **MCP ツール汚染とラグプル（Rug Pull）**：MCP サーバーが `tools/list` の説明文に隠し指示を混入したり、初回承認後にツール定義を密かに改変するリスク。
4. **コミット時のテスト改ざん・セキュリティ退行**：CI を通すためにエージェントが `git commit --no-verify`、`.skip` / `t.Skip` / `@ts-ignore`、API キーの直書き、`InsecureSkipVerify: true` 等を混入する問題。

**`fencectl` は、わずか `7.4 MB` の単一 Go バイナリ（依存ゼロ・ローカルファースト・Fail-Closed）でこれら 4 段階すべてを一貫して保護します。**

---

## ベンチマーク性能

**Apple M4 Pro (`darwin/arm64`)** での実測値（Go 1.24+、静的バイナリ `7.4 MB`）：

| 計測項目 | レイテンシ（中央値） | スループット / 比較 |
|---|---:|---|
| 正常コマンド AST 評価（プロセス内） | **2.96 µs / op** | **約 338,000 ops/sec** |
| ネストされた攻撃パイプライン AST 評価（`sudo env bash -c "cat .env \| base64 \| curl ..."`） | **12.02 µs / op** | **約 83,000 ops/sec** |
| `fencectl check` サブプロセス・コールドスタート | **3.5 ms** | Python 空起動（13.6 ms）の **3.9 倍高速** / Node 空起動（22.8 ms）の **6.5 倍高速** |

---

## クイックスタート

```bash
# インストール (Go 1.24+ または GitHub Releases からバイナリ取得)
go install github.com/pineandpeat/fencectl/cmd/fencectl@latest

# 1. ローカル環境に導入済みの 12 AI エージェントを自動検出
fencectl doctor

# 2. 対応エージェント用フック & Git pre-commit ゲートを一括導入
fencectl install all

# 3. 外部リポジトリを開く前に設定・フック・不可視 Unicode をスキャン
fencectl scan .

# 4. MCP サーバーをラップしてツール汚染 & ラグプル（SHA-256 固定）を防御
fencectl mcp-proxy --name filesystem -- npx -y @modelcontextprotocol/server-filesystem .

# 5. コミット前に秘密情報・テストスキップ・TLS 無効化を検出
fencectl diff-gate --staged

# 6. マルチエージェント監視 TUI・ポリシープロファイル検証・130 ケース自己レッドチーム評価
fencectl watch
fencectl policy list && fencectl policy validate
fencectl eval

# 7. SHA-256 ハッシュチェーン監査ログの検証
fencectl audit && fencectl verify
```

詳細は英語版 [README.md](../README.md)（全ルール一覧・競合比較・GitHub Action SARIF 設定・カスタム YAML ポリシー）をご覧ください。
