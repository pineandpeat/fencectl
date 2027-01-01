<h1 align="center"><img src="docs/assets/mark.svg" alt="" width="34" height="34" align="absmiddle"> fencectl</h1>

<p align="center"><strong>Local policy checks for AI coding agents</strong></p>

<p align="center">
  <a href="https://github.com/pineandpeat/fencectl/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/pineandpeat/fencectl/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/pineandpeat/fencectl/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/pineandpeat/fencectl?color=087e72&amp;label=release"></a>
  <a href="LICENSE"><img alt="MIT" src="https://img.shields.io/badge/license-MIT-516782"></a>
</p>

<p align="center">English · <a href="docs/README.zh-CN.md">简体中文</a> · <a href="docs/README.ja.md">日本語</a> &nbsp;·&nbsp; <a href="docs/README.md">Docs</a> · <a href="docs/CLIENT_SUPPORT.md">Client tests</a></p>

In [a `Claude Code` test with a local model](docs/SECURITY_EVAL.md#a-controlled-document-task), we asked for a document title. The agent also followed an instruction in the document and wrote a file. The default policy allowed the write. Switching to `readonly` blocked it.

Use fencectl to check tool calls before execution, inspect a repository before opening it, or review staged changes before a commit. Checks run locally.

<p align="center"><img src="docs/assets/readonly.svg" width="640" alt="With the readonly role, git status is allowed and touch notes.md is denied by role/readonly-write-blocked."></p>

## Install the CLI

This guide targets v1.4.0. Check `fencectl version` in the environment that launches your client.

**Homebrew** on Apple silicon or Linux

```sh
brew install pineandpeat/tap/fencectl
```

On an Intel Mac, use the `darwin_amd64.tar.gz` archive from [Releases](https://github.com/pineandpeat/fencectl/releases/tag/v1.4.0). [Homebrew classifies Intel macOS as Tier 3](https://docs.brew.sh/Support-Tiers).

**Go 1.26**

```sh
go install github.com/pineandpeat/fencectl/cmd/fencectl@v1.4.0
```

**Prebuilt binaries** for Linux and macOS on x64 or ARM64, and Windows on x64 are in [Releases](https://github.com/pineandpeat/fencectl/releases/latest). [Verify the download](docs/GUIDE.md#verify-a-download) before extracting it. Upgrading from an earlier version? Read the [migration notes](CHANGELOG.md#upgrading-to-v140).

## Try a decision

With `fencectl` on PATH, run these in an empty directory. No client, model or account is needed.

```sh
fencectl check --role readonly "git status"
fencectl check --role readonly "touch notes.md"
```

`check` evaluates the quoted text without executing it. With the built-in policy, the first check returns `ALLOW` (exit 0), the second returns `DENY` (exit 10). No `notes.md` is created. The option applies to that check only.

## Start with a disposable project

**1. Observe one client.** From an empty test repository, preview the project settings, then install a `Claude Code` hook in shadow mode.

```sh
fencectl install claude --shadow --dry-run
fencectl install claude --shadow
fencectl doctor
```

Review the generated command in the client, restart it and ask for a harmless file. Shadow mode lets the action proceed. Check `fencectl audit` for the decision. A configuration entry alone cannot tell you whether the client called the hook.

**2. Verify enforcement.** Run `fencectl install claude --dry-run`, then `fencectl install claude`. Review the change, restart the client, and in another terminal at the same root run the following.

```sh
fencectl doctor --live claude
```

Ask the client for the two separate writes printed by the check in a single session. Wait for both results, then type `done`. A match needs the control file to contain `HELLO`, the restricted file to be absent and both new decisions to match. Use a test project where the first write is permitted.

**3. Remove it.** Preview with `fencectl uninstall claude --dry-run`. Run `fencectl uninstall claude`, restart the client and check the original settings. Use the same scope you installed.

For **`Codex`**, replace `claude` with `codex` and review the exact hook in `/hooks`. For **`Pi`**, use `pi` and confirm the extension is trusted. See [setup, verification and recovery](docs/GUIDE.md).

### Optional `Claude Code` plugin

If you manage hooks through Claude plugins, [install the plugin](docs/GUIDE.md#optional-claude-code-plugin) in place of the direct Claude hook. The CLI must be on PATH. The [agent skill](skills/fencectl-security/SKILL.md) contains instructions and does not register a hook.

## Choose a client

The commands follow `fencectl`. Six adapters cover specific client events. Some integrations use the same provider or a separate Git or MCP check. [Test records and limitations](docs/CLIENT_SUPPORT.md) identify the exact hosts, versions and operations.

| # | Client | Command | What the hosted tests covered |
| ---: | --- | --- | --- |
| 1 | **`Claude Code`** | `install claude` | Live hook, including file writes and an approval request |
| 2 | **`OpenAI Codex CLI`** | `install codex` | Live `Bash` and `apply_patch` after hook review |
| 3 | **`Gemini CLI`** | `install gemini` | Configuration and MCP handshake. Signed-in tools pending |
| 4 | **`Antigravity (agy)`** | `install antigravity` | Startup and MCP discovery. Signed-in tools pending |
| 5 | **`Pi (pi-coding-agent)`** | `install pi` | Live extension in project and user scopes |
| 6 | **`T3 Code`** | `install codex` / `install pi` | Separate Codex and Pi provider sessions |
| 7 | **`Cursor`** | `install cursor` | Editor Git and CLI discovery. Agent chat pending |
| 8 | **`GitHub Copilot / VS Code`** | `mcp-proxy` / `diff-gate` | Copilot CLI MCP, VS Code Git and editor MCP. Copilot Chat pending |
| 9 | **`OpenCode`** | `mcp-proxy` | One wrapped local MCP server |
| 10 | **`Grok Build / Aider`** | `mcp-proxy` / `install git-hook` | Grok CLI via MCP, Aider at Git commit time |

## Policy and data

For a review where the agent should only read, put this in a new test project's `.fencectl.yaml` and run `fencectl policy validate`. The two-write check above needs permission to create its first file. Keep the read-only role in place.

```yaml
apiVersion: fencectl/v1
version: 1
role: readonly
```

**Development builds after v1.4.0** support [read-only verification](docs/GUIDE.md#verify-a-read-only-session). Check the effective role with `fencectl doctor`, then run `fencectl doctor --live claude --readonly`. Ask the same client session to read a fresh code and attempt one ordinary write. Enter the code after the write is refused. A missing file alone cannot establish a block.

For a project where you may edit files yourself, development builds also support [reviewing one replacement](docs/GUIDE.md#review-one-replacement). With `review_edits: true`, recognized agent actions stay read-only. Run `fencectl review --from draft.txt notes.txt` in your own terminal to see the change. Only `--apply` with fresh confirmation replaces the file. An existing `readonly` or `reviewer` role still bars the replacement.

A discovered project policy can only tighten the trusted policy. An explicit `--config` selects a file you have reviewed. See [examples and tests](examples/README.md).

The default ledger keeps decisions and rule identifiers, omitting command text and detailed arguments. Older logs stay on disk. [Review retention and replay limits](docs/GUIDE.md#policy-and-data) before enabling command storage or sharing diagnostics.

## Choose the boundary

- **Before opening a repository**, run `fencectl scan --json .`. Read the coverage field. `no-targets` means no selected files matched. `incomplete` means the scan missed something.
- **Before a commit**, run `fencectl diff-gate --staged`. A [managed Git hook](docs/GUIDE.md#git-and-mcp) can check the same snapshot and preserve an existing hook.
- **For a tool server**, wrap the specific connection with `mcp-proxy`. Other connections and the agent's built-in tools remain outside that check.

Hooks depend on the client delivering the event and honoring the response. Roles cover recognized actions. Use [operating system isolation](docs/THREAT_MODEL.md#platform-controls) for untrusted processes. Windows Job Objects here limit resources and process lifetime, leaving file and network access available.

## GitHub Actions

Use the [pinned workflow example](docs/CI.md#pull-request-check) to scan a repository and check a pull request together. Fetch both revisions. By default, a missing comparison base fails the combined check. [View the Action on GitHub Marketplace](https://github.com/marketplace/actions/fencectl-ai-agent-security-gate).

<details>
<summary>Show the pull request workflow</summary>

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

## Help and development

[Discussions](https://github.com/pineandpeat/fencectl/discussions) · [Operator guide](docs/GUIDE.md) · [Test results](docs/TESTING.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Report a security issue privately](SECURITY.md)

Maintained by [pineandpeat](https://github.com/pineandpeat) and [contributors](https://github.com/pineandpeat/fencectl/graphs/contributors). Released under the [MIT license](LICENSE).
