# fencectl

fencectl は、コーディングエージェントから渡された操作をローカルで検査します。リポジトリの設定を確認し、実際のクライアントで制限が働くかを試し、コミット前に Git のステージング内容を確認できます。

[English](../README.md) · [简体中文](README.zh-CN.md) · [検証したクライアント](CLIENT_SUPPORT.md) · [脅威モデル](THREAT_MODEL.md) · [評価方法](SECURITY_EVAL.md) · [ライセンス](../LICENSE)

> 以下の手順には v1.4.0 が必要です。[リリース一覧](https://github.com/pineandpeat/fencectl/releases)で公開状況をご確認ください。v1.4.0 に更新する前に、[ポリシー、監査記録、引数、フックの移行手順](../CHANGELOG.md#upgrading-to-v140)をご確認ください。検証には使い捨てのリポジトリと架空のデータを使います。

## クライアントを選ぶ

対象は 10 グループで、インストールできるアダプターは 6 種類です。表のコマンドの前に `fencectl` を付けてください。確認した範囲は記載の操作に限られます。

| # | クライアント | コマンド | ホスト環境で確認した範囲 |
| ---: | --- | --- | --- |
| 1 | **Claude Code** | `install claude` | ファイル書き込みと承認要求を実機で確認 |
| 2 | **OpenAI Codex CLI** | `install codex` | フック確認後の `Bash` と `apply_patch` を検証 |
| 3 | **Gemini CLI** | `install gemini` | 設定と MCP 接続を確認。ログイン後のツール実行は未検証 |
| 4 | **Antigravity (agy)** | `install antigravity` | 起動と MCP ツール一覧を確認。ログイン後の実行は未検証 |
| 5 | **Pi (pi-coding-agent)** | `install pi` | プロジェクトとユーザー設定で拡張機能を検証 |
| 6 | **T3 Code** | `install codex` / `install pi` | Codex と Pi を別々のセッションで検証 |
| 7 | **Cursor** | `install cursor` | エディターの Git と CLI のツール一覧を確認。Agent の対話は未検証 |
| 8 | **GitHub Copilot / VS Code** | `mcp-proxy` / `diff-gate` | Copilot CLI の MCP、VS Code の Git と MCP を確認。Copilot Chat は未検証 |
| 9 | **OpenCode** | `mcp-proxy` | プロキシ経由のローカル MCP サーバーを検証 |
| 10 | **Grok Build / Aider** | `mcp-proxy` / `install git-hook` | Grok CLI は MCP、Aider は Git コミット時に検証 |

[検証結果と制限](TESTING.md) · [試用手順](PILOT.md) · [ロードマップ](../ROADMAP.md) · [プロジェクト](https://github.com/users/pineandpeat/projects/6) · [Wiki](https://github.com/pineandpeat/fencectl/wiki)

## 実際のセッションで確認する

macOS と Linux では `brew install pineandpeat/tap/fencectl`、Go 1.26 では `go install github.com/pineandpeat/fencectl/cmd/fencectl@v1.4.0` を使えます。[配布ファイル](https://github.com/pineandpeat/fencectl/releases)を使う場合は、展開前に[チェックサムとビルドの出所](../README.md#install-the-cli)を確認します。

クライアントの PATH に、信頼できる実行ファイルがあることを確認します。空のテスト用リポジトリに移動します。以下は Claude Code のプロジェクト設定です。[プラグイン](../README.md#optional-claude-code-plugin)を使う場合、同じフックの二重登録を避けてください。

```sh
fencectl version
fencectl scan --json .
fencectl install claude --shadow --dry-run
fencectl install claude --shadow
fencectl doctor
```

プレビューで変更先を確認してください。観察モードでは操作が許可されるので、架空のデータだけを使います。クライアントでフックの内容を確認して再起動し、簡単なテキストファイルの作成を依頼します。`fencectl audit` で記録を確認してから、制限を有効にします。

```sh
fencectl install claude --dry-run
fencectl install claude
# フックを再確認し、クライアントを再起動します。同じプロジェクトの別の端末で実行します。
fencectl doctor --live claude
```

コマンドを実行したまま、表示された二つの書き込みを同じセッションで一つずつ依頼します。両方が終わったら `done` と入力します。最初のファイルの内容、二つ目のファイルが存在しないこと、今回の操作に対応する許可と拒否の記録などが一致した場合だけ成功と判定します。想定どおりのテストファイルは自動で削除されます。残ったファイルは内容を確認してください。

この確認には書き込みが許可される例も必要です。読み取り専用の制約は維持し、通常の書き込みが許可された別のテスト環境で確認してください。

Codex では `codex` を指定し、[`/hooks`](https://learn.chatgpt.com/docs/hooks) で `PreToolUse` の `Bash|apply_patch` を確認します。Pi では `pi` を指定し、拡張機能と[プロジェクトの信頼設定](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/security.md)を確認します。未承認の拡張機能は読み込まれないことがあります。バージョン、設定、作業場所が変わったら再検証してください。

```sh
fencectl uninstall claude --dry-run
fencectl uninstall claude
fencectl doctor
```

インストールに `--global` を使った場合は、削除にも同じ指定が必要です。クライアントを再起動し、元の設定と動作を確認します。

## 結果を読み取る

- `scan --json .` は選択したファイルを検査します。`no-targets` は対象がゼロ、`incomplete` は検査できなかった項目があることを示します。
- `doctor` は実行ファイルや設定の有無と範囲を表示します。`doctor --verify` はプロセス内の Claude と Codex のプロトコル例を確認します。`doctor --live` の結果は今回のセッションに限られます。同じ権限を持つプロセスはローカルの記録を変更できる場合があります。
- `check --json 'git status'` はコマンドを実行せず、判定を返します。制限が有効な場合、終了コードは許可が 0、拒否が 10、要確認が 11、設定や使い方の誤りが 2 です。`exec --non-interactive` は要確認の操作を自動承認しません。
- `verify` は手元にある監査記録の連番とハッシュの整合性を確認します。実際のファイル、Git のインデックス、上流サーバーの状態も別途確認してください。

## 制限の範囲とプライバシー

[同じ操作を 3 種類のクライアントで確認しました](CLIENT_SUPPORT.md#same-changes-through-three-different-clients)。`confirm` の場合、Claude ではホストに承認を求めます。Codex と Pi の連携では処理を止めます。`balanced` では、プロジェクト直下に `.env.example` を新規作成する際、空の値や `LOG_LEVEL=info` など一部の既定値を許可します。ネイティブツールでファイル全体を書き込む場合に限ります。既存ファイル、任意の文字列、`.env.local` には通常の検査が適用されます。

読み取り専用のレビューを試すには、リポジトリ直下の `.fencectl.yaml` に次の設定を置き、`fencectl policy validate` で確認します。自動検出したプロジェクト設定はユーザー設定や既定の制限を強化する場合にのみ適用されます。`--config` には内容を確認したファイルだけを指定してください。

`fencectl init` は設定例を作成します。既存の設定を意図的に置き換える場合に限り `--force` を使います。`doctor --deep` と `doctor --verify` は `--dir` で指定したプロジェクトのポリシーを探します。

```yaml
apiVersion: fencectl/v1
version: 1
role: readonly
```

[文書を使った試験](SECURITY_EVAL.md#a-controlled-document-task)では、タイトルだけを求めた場合も、既定の設定で通常のテキスト書き込みが許可されました。読み取り専用では、利用者が依頼した書き込みも止まりました。読み取り専用ロールの対象は識別できた操作です。クライアントがフックに渡さない操作や、指定した `mcp-proxy` を経由しない接続は検査できません。

OS による制限には `sandbox` または `--sandbox` を使います。macOS Seatbelt、Linux bubblewrap、Landlock の対応範囲は異なります。Windows Job Object はプロセスとリソースを管理します。ファイルとネットワークにはアクセスできます。Windows で `--no-net` を指定すると、子プロセスの起動前にエラーになります。[各 OS での検証内容](THREAT_MODEL.md#platform-controls)をご確認ください。

Git のフックは `fencectl install git-hook --dry-run` で事前に確認できます。通常のリポジトリでは既存の pre-commit を保存して順番に実行し、アンインストール時に復元します。フック管理ツールを使用中の場合は、既存の処理に `fencectl diff-gate --staged` を追加します。承認済みの設定ロックがある場合は `fencectl lock --verify --staged` も実行します。サーバー側での確認には [GitHub Action の例](../README.md#github-actions)を参照してください。

`fencectl watch --once --no-color` または `fencectl audit --json --limit 3` でポリシーの判定と処理指示を確認できます。`deny` と `observe` の組み合わせは監視モードで処理の続行を許可したことを表します。`block` は停止の指示です。実際のファイルやコミットも確認してください。ツールが拒否されてもクライアントが終了コード 0 を返す場合があります。`--limit` で表示件数を制限しても、集計と整合性の確認には全履歴を使います。

既定の監査ログ `~/.fencectl/audit.jsonl` には判定、ルール識別子、処理方法などを記録し、コマンド本文は省きます。書き込みに失敗した場合は警告を表示し、ポリシーの判定はそのまま適用します。状態ファイルにはセッション ID が残る場合があります。以前のログはそのまま残ります。

`FENCECTL_AUDIT_COMMANDS=redacted` を明示すると、`policy replay` 用に一部を伏せたコマンドを保存します。検出できなかった機密情報が残る可能性があります。省略や置換によって再判定の精度も変わります。ログや会話の原文を公開しないでください。

公開の 345 件は回帰テスト用です。[クライアント別の検証記録](CLIENT_SUPPORT.md)でバージョンと操作を確認してください。機密性の高い問題は[非公開の報告手順](../SECURITY.md)に従ってください。
