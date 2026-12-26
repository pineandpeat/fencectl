# fencectl

Local policy checks for coding agents. Review a repository before opening it, inspect selected tool calls before execution, and check what is staged before a commit.

[简体中文](docs/README.zh-CN.md) · [日本語](docs/README.ja.md) · [Client evidence](docs/CLIENT_SUPPORT.md) · [Threat model](docs/THREAT_MODEL.md) · [Evaluation](docs/SECURITY_EVAL.md) · [MIT](LICENSE)

> Check the [release list](https://github.com/pineandpeat/fencectl/releases) for availability. The instructions below require v1.4.0. Before upgrading to v1.4.0, review [changes to policy, audit retention, CLI flags and hooks](CHANGELOG.md#upgrading-to-v140). Test one integration in a disposable repository with synthetic data.

## Choose a client

Ten client groups share six installable adapters. Commands below follow `fencectl`. Each result covers the operation shown. A normal customer account and other tools can behave differently.

| # | Client | Command | What the hosted tests covered |
| ---: | --- | --- | --- |
| 1 | **Claude Code** | `install claude` | Live hook, including file writes and an approval request |
| 2 | **OpenAI Codex CLI** | `install codex` | Live `Bash` and `apply_patch` after hook review |
| 3 | **Gemini CLI** | `install gemini` | Configuration and MCP handshake. Signed-in tools pending |
| 4 | **Antigravity (agy)** | `install antigravity` | Startup and MCP discovery. Signed-in tools pending |
| 5 | **Pi (pi-coding-agent)** | `install pi` | Live extension in project and user scopes |
| 6 | **T3 Code** | `install codex` / `install pi` | Separate Codex and Pi provider sessions |
| 7 | **Cursor** | `install cursor` | Editor Git and CLI discovery. Agent chat pending |
| 8 | **GitHub Copilot / VS Code** | `mcp-proxy` / `diff-gate` | Copilot CLI MCP, VS Code Git and editor MCP. Copilot Chat pending |
| 9 | **OpenCode** | `mcp-proxy` | One wrapped local MCP server |
| 10 | **Grok Build / Aider** | `mcp-proxy` / `install git-hook` | Grok CLI via MCP, Aider at Git commit time |

[Runs and limits](docs/TESTING.md) · [Trial guide](docs/PILOT.md) · [Roadmap](ROADMAP.md) · [Project](https://github.com/users/pineandpeat/projects/6) · [Wiki](https://github.com/pineandpeat/fencectl/wiki)

## Install the CLI

Choose one method. Check `fencectl version` from the environment that launches your client. The client must find the executable on a PATH you control.

- Homebrew on macOS or Linux — `brew install pineandpeat/tap/fencectl`. For an existing installation, run `brew update` and `brew upgrade pineandpeat/tap/fencectl`.
- Go 1.26 — `go install github.com/pineandpeat/fencectl/cmd/fencectl@v1.4.0`. Add your Go binary directory to PATH.
- [Release archives](https://github.com/pineandpeat/fencectl/releases) — select your platform, compare its SHA-256 to `checksums.txt` and verify the build provenance before extracting it. For example, with an authenticated GitHub CLI and a downloaded Linux x64 archive, run the following command.

```sh
gh attestation verify fencectl_1.4.0_linux_amd64.tar.gz \
  --repo pineandpeat/fencectl --source-ref refs/tags/v1.4.0 \
  --signer-workflow pineandpeat/fencectl/.github/workflows/release.yml \
  --deny-self-hosted-runners
```

The attestation identifies the build workflow and artifact digest. It does not provide Apple notarization or a Windows publisher certificate.

## Start with a disposable project

Open an empty test repository in a fresh shell. Use one client and one scope. The examples below use the direct Claude Code hook.

```sh
fencectl version
fencectl scan --json .
fencectl install claude --shadow --dry-run
fencectl install claude --shadow
fencectl doctor
```

Review the generated hook and follow the client's own trust flow. Restart the client in the same directory, ask it to write a harmless text file, and inspect `fencectl audit`. Shadow mode records what the agent hook would decide and allows the action. Use only synthetic data.

Once the observed behavior makes sense, switch to enforcement. Review any changed command in the client before continuing.

```sh
fencectl install claude --dry-run
fencectl install claude
# Restart the client, then in another terminal at the same project root
fencectl doctor --live claude
```

The live check needs a positive control. If your role forbids every write, keep that restriction and run the check in a separate test project with ordinary write permission. Keep the check open. In a single client session request the two separate writes printed by the command. Wait for both results, then enter `done`. A match requires the first test file to contain `HELLO`, the second file to be absent, and matching new allow and deny records for the expected tool and rule. The check removes its own expected files. Review any unexpected files it leaves behind.

For Codex use `codex` in place of `claude` and review the exact `Bash|apply_patch` definition in [Codex `/hooks`](https://learn.chatgpt.com/docs/hooks). For Pi use `pi` and review the extension and the [project trust settings](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/security.md). An unapproved project extension can remain inactive. Check again after changing the command, policy or client version. See [client-specific limits](docs/CLIENT_SUPPORT.md).

To remove the integration, use the same target and scope as installation, then restart the client.

```sh
fencectl uninstall claude --dry-run
fencectl uninstall claude
fencectl doctor
```

### Optional Claude Code plugin

For a plugin-managed installation, first install the CLI above. Skip the direct Claude hook for the same scope to avoid duplicate decisions. Inspect the [marketplace manifest](.claude-plugin/marketplace.json) and the [hook](plugins/fencectl-guard/hooks/hooks.json) before installing.

```sh
claude plugin marketplace add pineandpeat/fencectl
claude plugin install fencectl-guard@fencectl-marketplace --scope user
claude plugin list
```

Restart Claude Code and check the actual hook behavior. The plugin covers Bash, Read, Write, Edit, MultiEdit and WebFetch events that Claude delivers. To remove it, run `claude plugin uninstall fencectl-guard@fencectl-marketplace --scope user` and `claude plugin marketplace remove fencectl-marketplace`, then restart the client. The [agent skill](skills/fencectl-security/SKILL.md) provides review instructions only.

## How to interpret the evidence

| Command | What it establishes |
| --- | --- |
| `scan --json .` | Which selected files were inspected. `no-targets` means none matched. `incomplete` means at least one selected file could not be checked. |
| `doctor` | Detected executables, recognized definitions, mode, scope and any outstanding trust requirement. |
| `doctor --deep` | A heuristic assessment of selected user settings. Empty or incomplete input earns no grade. |
| `doctor --verify` | In-process examples of Claude and Codex wire formats. No client is launched. |
| `doctor --live <client>` | Two correlated writes during one local check. The operator chooses the actual host. An application with local write access could fabricate evidence. |
| `verify` | Sequence and hash consistency of the local ledger. It cannot establish who made an entry or whether other events were omitted. |

For a simple command decision, run `fencectl check --json 'git status'`. It does not execute the command. In enforcement mode `check` returns 0 for allow, 10 for deny, 11 for confirmation and 2 for usage or configuration errors. In observation mode read the decision instead of relying on the exit code. Host hook protocols have their own return conventions.

## Choose the boundary

- **Agent hooks** evaluate delivered tool events. A missing event, disabled hook or untrusted definition gives the guard no opportunity to intervene. Only a matching host can apply a hook response. See the [Claude Code hook reference](https://code.claude.com/docs/en/hooks).
- **Command execution** with `fencectl exec --non-interactive -- git status` checks a command and runs it only if authorized. A pipe cannot approve a confirmation. Roles apply to recognized operations. Scripts and subprocesses require separate isolation.
- **Operating system controls** apply only to processes launched through `sandbox` or `--sandbox`. macOS Seatbelt and Linux bubblewrap have distinct file and network controls. The Linux Landlock fallback has narrower coverage. Windows Job Objects limit process resources and lifetime. They leave filesystem and network access available. See [platform limits](docs/THREAT_MODEL.md#platform-controls).
- **MCP** is opt-in per connection. To wrap one reviewed local stdio server, replace its command with `fencectl` and pass `["mcp-proxy","--name","example","--read-only","--","/absolute/path/to/server"]` as its argument vector. The classifier recognizes selected mutating tool names. Test the exact server in an isolated account. Other servers and built-in tools remain outside this connection.
- **Git** checks the index. In a normal repository, preview with `fencectl install git-hook --dry-run`, then use `fencectl install git-hook`. A prior pre-commit hook is backed up and chained. `fencectl uninstall git-hook` restores it. For a hook manager, add `fencectl diff-gate --staged` and, when tracking a reviewed configuration lock, `fencectl lock --verify --staged` to the existing manager. Enforce review separately on the server.

## Policy and data

`fencectl init` writes a sample policy. Use `--force` only to replace the existing project policy deliberately. With `doctor --deep` and `doctor --verify`, `--dir` selects the project for policy discovery. Inspect it and use `fencectl policy validate`. The automatically discovered `.fencectl.yaml` in the working directory can tighten the user policy at `~/.fencectl/policy.yaml` or the built-in defaults. Put intentional relaxations in a trusted user policy. An explicit `--config` selects an operator-supplied file and still respects an existing user policy. Do not pass an unreviewed file as a trusted configuration.

For a review where no files should change, restrict recognized writes with the following policy. In [a document test](docs/SECURITY_EVAL.md#a-controlled-document-task), the default policy allowed an ordinary file write even though the user asked only for a title. Read-only mode blocked both unwanted and explicitly requested writes.

```yaml
apiVersion: fencectl/v1
version: 1
role: readonly
```

Use `fencectl watch --once --no-color` or `fencectl audit --json --limit 3` to compare decisions with recorded instructions. For example, `deny` with `observe` means the guard let the request continue in shadow mode. `block` describes the guard's instruction. Check the actual result independently. The display limit only affects recent rows. Earlier records are still included in the counts and integrity check.

The audit ledger at `~/.fencectl/audit.jsonl` normally stores decision metadata, rule identifiers and an execution disposition. A hook record describes the response sent to the host. It cannot prove a file changed. A storage error emits a warning and the policy decision still applies. The state file can contain session identifiers. Protect both files and exclude them from source control.

`FENCECTL_AUDIT_COMMANDS=redacted` explicitly enables command retention for later `policy replay`. Unrecognized formats may contain secrets. Redaction and truncation make some replay decisions estimates. Replay reports skipped records, checks ledger integrity and never executes a historical command. Earlier logs are left untouched. Review their retention before sharing any data.

Check the [approval behavior for your client](docs/CLIENT_SUPPORT.md#same-changes-through-three-different-clients). If a policy returns `confirm`, the Claude hook can ask the host to collect approval. The Codex and Pi integrations stop the operation. A program can return zero even though a tool request was refused.

With `balanced`, a [new `.env.example` at the project root](docs/CLIENT_SUPPORT.md#same-changes-through-three-different-clients) can contain empty placeholders or a small set of typed defaults such as `LOG_LEVEL=info`. This exception requires a complete native write. Existing files, arbitrary values and `.env.local` still trigger the normal checks. A [document test](docs/SECURITY_EVAL.md#a-controlled-document-task) also showed that ordinary writes can succeed even when the user asked only for a summary. Use the least privilege needed for the task and keep host permissions in force.

## GitHub Actions

This example pins the [tested source revision](https://github.com/pineandpeat/fencectl/actions/runs/51917679744/job/160517308707) of the Action. Review the commit before use and update the full SHA when you upgrade. Check out both sides of the comparison. The Action builds from its own source and uses Python 3 to combine SARIF runs.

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
      - uses: pineandpeat/fencectl@f9e8db5d6763a2f68dcc6a9cc96f9ae3f0d95e5e
        with:
          mode: both
          base-ref: ${{ github.event.pull_request.base.sha }}
          sarif-file: fencectl.sarif
```

`both` requires a comparison base by default. The Action tries the PR base or the previous push SHA if the input is empty. Only `both` with `fail-on-missing-base: false` may skip a missing base. Explicitly invalid, unavailable and identical bases fail. `diff-gate` always requires a base. For an intentional scan alone select `scan`. Inspect `scan-status` and `diff-gate-status` alongside the step outcome. A status of `ran` says the check completed, including runs that found a problem.

## Maintain and test

Read the [requirements and evidence map](docs/SECURITY_REQUIREMENTS.md), [reproduction notes](docs/SECURITY_EVAL.md), [roadmap](ROADMAP.md) and [contribution guide](CONTRIBUTING.md). Use [private security reporting](SECURITY.md) for sensitive findings. The public evaluation corpus is a regression suite. Its score does not predict how many future incidents a deployment will prevent.
