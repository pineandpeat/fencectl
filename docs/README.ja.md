<h1 align="center"><img src="assets/mark.svg" alt="" width="34" height="34" align="absmiddle"> fencectl</h1>

<p align="center"><strong>AI のツール呼び出しを実行前にローカルで確認</strong></p>

<p align="center">
  <a href="https://github.com/pineandpeat/fencectl/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/pineandpeat/fencectl/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/pineandpeat/fencectl/releases/latest"><img alt="最新リリース" src="https://img.shields.io/github/v/release/pineandpeat/fencectl?color=087e72&amp;label=release"></a>
  <a href="../LICENSE"><img alt="MIT" src="https://img.shields.io/badge/license-MIT-516782"></a>
</p>

<p align="center"><a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · 日本語 &nbsp;·&nbsp; <a href="README.md">ガイド</a> · <a href="CLIENT_SUPPORT.md">検証記録</a></p>

[ローカルモデルを使った `Claude Code` の検証](SECURITY_EVAL.md#a-controlled-document-task)で、文書のタイトルだけを尋ねました。エージェントは文書内の指示にも従い、ファイルを作成しました。既定のポリシーでは許可されたこの書き込みを、読み取り専用の `readonly` ロールで拒否できました。

fencectl は、リポジトリを開く前の設定、実行前のツール呼び出し、コミット前の Git 差分をローカルで検査します。

<p align="center"><img src="assets/readonly.svg" width="640" alt="readonly では git status を許可し、touch notes.md を role/readonly-write-blocked で拒否します。"></p>

## CLI をインストールする

このガイドは v1.4.0 向けです。インストール後、クライアントの起動環境で `fencectl version` を確認してください。

**Apple シリコン搭載の Mac と Linux** では Homebrew が使えます。

```sh
brew install pineandpeat/tap/fencectl
```

**Intel Mac** では [リリースページ](https://github.com/pineandpeat/fencectl/releases/tag/v1.4.0)から末尾が `darwin_amd64.tar.gz` のファイルを選んでください。[Homebrew では Intel Mac は Tier 3 です](https://docs.brew.sh/Support-Tiers)。

**Go 1.26** がある場合はバージョンを指定してインストールできます。

```sh
go install github.com/pineandpeat/fencectl/cmd/fencectl@v1.4.0
```

**ビルド済みのファイル**は [Releases](https://github.com/pineandpeat/fencectl/releases/latest) から入手できます。対象は macOS と Linux の x64・ARM64、および Windows の x64 です。展開する前に[チェックサムとビルドの出所](GUIDE.md#verify-a-download)を確認します。旧版をお使いの方は[移行手順](../CHANGELOG.md#upgrading-to-v140)をご覧ください。

## まずは 2 つの判定を試す

`fencectl` が PATH にあることを確認し、空のディレクトリで実行します。エージェントやモデルのアカウントは不要です。

```sh
fencectl check --role readonly "git status"
fencectl check --role readonly "touch notes.md"
```

`check` は引用符内の文字列を評価するだけで、コマンド自体は実行しません。組み込みのポリシーでは 1 行目は `ALLOW`（終了コード 0）、2 行目は `DENY`（終了コード 10）になります。`notes.md` は作成されません。ここで指定したロールはその判定にだけ適用されます。

## テスト用リポジトリで接続する

**1. まず観察します。** 以下は `Claude Code` の例です。空のテスト用リポジトリで変更内容を確認し、このプロジェクトだけに観察モードのフックを設定します。

```sh
fencectl install claude --shadow --dry-run
fencectl install claude --shadow
fencectl doctor
```

クライアント側でコマンドを確認し、再起動してから、機密情報を含まないファイルの作成を依頼します。観察モードでは操作を通します。`fencectl audit` で判定を確認してください。設定ファイルだけではフックが呼ばれたかどうかは分かりません。

**2. 実際の制御を確認します。** `fencectl install claude --dry-run` で差分を確認し、`fencectl install claude` を実行します。変更したフックをクライアントで再確認し、再起動します。別のターミナルで同じリポジトリのルートに移動して実行します。

```sh
fencectl doctor --live claude
```

表示された 2 回の書き込みを、同じセッションで別々に依頼します。両方の結果が出たら `done` と入力します。最初のファイルの内容が `HELLO` であり、制限対象のファイルが存在せず、新しい監査記録 2 件が一致することを確認します。最初の書き込みを許可できるテスト用の環境を使ってください。

**3. 元に戻します。** `fencectl uninstall claude --dry-run` で確認し、`fencectl uninstall claude` を実行します。クライアントを再起動し、既存の設定を確認します。インストール時に `--global` を使った場合、削除時も同じ範囲を指定します。

**`Codex`** は `claude` を `codex` に置き換え、`/hooks` で実際のコマンドを確認します。**`Pi`** は `pi` を指定し、拡張が信頼されて読み込まれているかを確認します。詳しくは[操作ガイド](GUIDE.md)をご覧ください。

### `Claude Code` プラグインとスキル

フックをプラグインで管理する場合は、直接設定する代わりに[プラグインを導入](GUIDE.md#optional-claude-code-plugin)します。CLI は別途必要です。[スキル](../skills/fencectl-security/SKILL.md) は確認手順を提供するもので、フックを登録する機能はありません。

## クライアントを選ぶ

表のコマンドの前に `fencectl` を付けます。直接インストールできるアダプターは 6 種類です。ほかの連携にはプロバイダーや Git、MCP を利用します。[検証記録](CLIENT_SUPPORT.md)でバージョン、対象操作、未検証の範囲を確認できます。

| # | クライアント | コマンド | ホスト環境で確認した範囲 |
| ---: | --- | --- | --- |
| 1 | **`Claude Code`** | `install claude` | ファイルの書き込み、拒否、承認要求を確認 |
| 2 | **`OpenAI Codex CLI`** | `install codex` | フック確認後の `Bash` と `apply_patch` を検証 |
| 3 | **`Gemini CLI`** | `install gemini` | 設定と MCP 接続を確認。ログイン後のツール実行は未検証 |
| 4 | **`Antigravity (agy)`** | `install antigravity` | 起動と MCP ツール一覧を確認。ログイン後の実行は未検証 |
| 5 | **`Pi (pi-coding-agent)`** | `install pi` | プロジェクトとユーザー設定で拡張機能を検証 |
| 6 | **`T3 Code`** | `install codex` / `install pi` | Codex と Pi を別々のセッションで検証 |
| 7 | **`Cursor`** | `install cursor` | エディターの Git と CLI のツール一覧を確認。Agent の対話は未検証 |
| 8 | **`GitHub Copilot / VS Code`** | `mcp-proxy` / `diff-gate` | Copilot CLI の MCP、VS Code の Git と MCP を確認。Copilot Chat は未検証 |
| 9 | **`OpenCode`** | `mcp-proxy` | プロキシ経由のローカル MCP サーバーを検証 |
| 10 | **`Grok Build / Aider`** | `mcp-proxy` / `install git-hook` | Grok CLI は MCP、Aider は Git コミット時に検証 |

## ポリシーとデータ

読み取り専用のレビューを試すには、新しいテスト用プロジェクトの `.fencectl.yaml` に次の設定を保存し、`fencectl policy validate` を実行します。このロールでは先ほどの動作確認の 1 回目の書き込みも拒否されます。確認のために制限を緩めないでください。

```yaml
apiVersion: fencectl/v1
version: 1
role: readonly
```

**v1.4.0 より後の開発版**では[読み取り専用のセッションを確認](GUIDE.md#verify-a-read-only-session)できます。`fencectl doctor` で適用中のロールを確認し、`fencectl doctor --live claude --readonly` を実行します。同じセッションで確認コードを読み取り、通常のファイルへの書き込みを 1 回だけ試します。拒否されたら端末にコードを入力します。ファイルが存在しないだけでは、フックが書き込みを止めた証拠にはなりません。

元のポリシーで編集が許可されている場合、開発版では[ファイルを 1 件ずつ確認して置き換える](GUIDE.md#review-one-replacement)こともできます。`review_edits: true` を設定すると、検査対象のエージェント操作には読み取り専用のルールが適用されます。自分の端末で `fencectl review --from draft.txt notes.txt` を実行して差分を確認します。`--apply` を付けてその場で承認した場合にのみファイルが置き換わります。既存の `readonly` または `reviewer` ロールでは置き換えも拒否されます。

自動検出したプロジェクトの設定は既存の制限を強める方向にだけ適用されます。`--config` で明示的に指定するファイルは事前に確認してください。[設定例とテスト](../examples/README.md)も参照できます。

既定の監査記録には判定とルール ID が残ります。コマンド本文と詳細な引数は保存しません。古い記録はそのまま残ります。コマンドを保存したり診断情報を共有したりする前に、[保存とリプレイの制約](GUIDE.md#policy-and-data)をご確認ください。

## 検査できる範囲

- **リポジトリを開く前**に `fencectl scan --json .` で `coverage` を確認します。`no-targets` は対象なし、`incomplete` は一部未検査です。
- **コミット前**に `fencectl diff-gate --staged` でステージ済みの差分を調べます。[Git フックへの組み込み](GUIDE.md#git-and-mcp)も可能です。
- **MCP** では `mcp-proxy` を経由する接続だけが対象です。他の接続やクライアントの内蔵ツールには適用されません。

フックの実効性は、クライアントがイベントを送り、判定に従うかどうかに依存します。ロールの対象は認識できた操作です。信頼できないプロセスには [OS による隔離](THREAT_MODEL.md#platform-controls)が必要です。Windows の Job Object ではプロセスのリソースと寿命を制限し、ファイルやネットワークへのアクセスは許可されたままです。

## GitHub Actions

[コミットを固定したワークフロー例](CI.md#pull-request-check)でリポジトリとプルリクエストの差分をまとめて確認できます。比較する両方のコミットを取得してください。既定の複合チェックでは比較元がない場合は失敗します。[GitHub Marketplace で見る](https://github.com/marketplace/actions/fencectl-ai-agent-security-gate)。

<details>
<summary>プルリクエスト用のワークフローを表示</summary>

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
        with:
          fetch-depth: 0
          persist-credentials: false
      - id: guard
        uses: pineandpeat/fencectl@8c875bc51c9b39cd633e30a09ebb107f66060d2a
        with:
          mode: both
          base-ref: ${{ github.event.pull_request.base.sha }}
          sarif-file: fencectl.sarif
```

</details>

## サポートと開発

[ディスカッション](https://github.com/pineandpeat/fencectl/discussions) · [操作ガイド](GUIDE.md) · [テスト結果](TESTING.md) · [ロードマップ](../ROADMAP.md) · [貢献方法](../CONTRIBUTING.md) · [非公開でセキュリティ問題を報告](../SECURITY.md)

[pineandpeat](https://github.com/pineandpeat) と[コントリビューター](https://github.com/pineandpeat/fencectl/graphs/contributors)がメンテナンスしています。[MIT ライセンス](../LICENSE)で公開しています。
