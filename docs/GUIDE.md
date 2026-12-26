# Operating fencectl

[Install](../README.md#install-the-cli) · [Verify a download](#verify-a-download) · [Connect a client](#start-with-a-disposable-project) · [Troubleshoot](#when-the-result-is-unexpected) · [Git and MCP](#git-and-mcp) · [Audit and replay](#policy-and-data)

## Verify a download

Select the archive and `checksums.txt` from the [same release](https://github.com/pineandpeat/fencectl/releases). Linux and macOS use `.tar.gz`, Windows uses `.zip`. ARM64 and x64 are separate builds. The x64 filenames contain `amd64`, including on Intel Macs. On Intel macOS prefer the `darwin_amd64.tar.gz` archive. [Homebrew lists Intel Macs as Tier 3](https://docs.brew.sh/Support-Tiers).

1. Compare the exact archive's SHA-256 digest with its entry in the manifest. Use `sha256sum FILE` on Linux, `shasum -a 256 FILE` on macOS or `Get-FileHash -Algorithm SHA256 FILE` in PowerShell.
2. For v1.4.0, verify the build provenance with an authenticated GitHub CLI. Substitute your filename below. The same command works for `checksums.txt`. Stop if the filename, digest, source repository, tag or workflow is unexpected.
3. Extract only the expected executable into a directory you control. Put that directory on the client’s PATH. Run `fencectl version` from that environment. Restart an editor after changing its PATH.

```sh
gh attestation verify fencectl_1.4.0_linux_amd64.tar.gz \
  --repo pineandpeat/fencectl --source-ref refs/tags/v1.4.0 \
  --source-digest 8c875bc51c9b39cd633e30a09ebb107f66060d2a \
  --signer-workflow pineandpeat/fencectl/.github/workflows/release.yml \
  --deny-self-hosted-runners
```

The attestation identifies the build workflow and artifact digest. It does not provide Apple notarization or a Windows publisher certificate.

To update an existing Homebrew installation run `brew update`, then `brew upgrade pineandpeat/tap/fencectl`. To build from a reviewed checkout use Go 1.26 and `go install ./cmd/fencectl`. A checkout can contain changes beyond the published version.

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

For Codex use `codex` in place of `claude` and review the exact `Bash|apply_patch` definition in [Codex `/hooks`](https://learn.chatgpt.com/docs/hooks). For Pi use `pi` and review the extension and the [project trust settings](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/security.md). An unapproved project extension can remain inactive. Check again after changing the command, policy or client version. See [client-specific limits](CLIENT_SUPPORT.md).

To remove the integration, use the same target and scope as installation, then restart the client.

```sh
fencectl uninstall claude --dry-run
fencectl uninstall claude
fencectl doctor
```

If you used `--global`, keep it on the uninstall preview and actual uninstall. A managed hook and its hosting application are separate. Remove the hook while the CLI is still available.

### Optional Claude Code plugin

For a plugin-managed installation, first [install the CLI](../README.md#install-the-cli). Skip the direct Claude hook for the same scope to avoid duplicate decisions. Inspect the [marketplace manifest](../.claude-plugin/marketplace.json) and the [hook](../plugins/fencectl-guard/hooks/hooks.json) before installing.

```sh
claude plugin marketplace add pineandpeat/fencectl
claude plugin install fencectl-guard@fencectl-marketplace --scope user
claude plugin list
```

Restart Claude Code and check the actual hook behavior. The plugin covers Bash, Read, Write, Edit, MultiEdit and WebFetch events that Claude delivers. To remove it, run `claude plugin uninstall fencectl-guard@fencectl-marketplace --scope user` and `claude plugin marketplace remove fencectl-marketplace`, then restart the client. The [agent skill](../skills/fencectl-security/SKILL.md) provides review instructions only.

### Agent skill

The [skill](../skills/fencectl-security/SKILL.md) teaches a client how to request a check. Read it before adding it to a trusted project. Copy the `fencectl-security` directory under `.agents/skills/` for Codex and Gemini CLI, or `.claude/skills/` for Claude Code. Retain the `SKILL.md` filename. Restart the client or refresh its skills. Remove only the directory you added when finished.

[Hosted installation evidence](https://github.com/pineandpeat/fencectl/actions/runs/51929429644/job/160554845788) covers the public plugin and skill. The test compared installed files, asked each client to list skills and removed the plugin. Skill discovery does not establish real tool delivery.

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

## When the result is unexpected

| Symptom | Check next |
| --- | --- |
| The terminal finds the binary, the editor does not | Compare their PATH and home directory settings. Check for another copy with `command -v fencectl` or `Get-Command fencectl` in PowerShell. |
| Configuration exists but no new events appear | Verify project versus user scope, restart the client and check its trust settings and tool matcher. A native denial can prevent a hook event. |
| A deny decision appears but a file was created | Look for `observe`, a second tool path or another client process. Stop unattended work until a controlled test explains the mismatch. |
| The first live write also fails | Check a restrictive role, native permission or a caller that never attempted the tool. Use a clean test project for the positive control. Keep production restrictions in place. |
| A scan says `no-targets` or `incomplete` | Check the selected root, permissions, coverage and skipped counts. Resolve missing inputs before claiming coverage. |
| Uninstall reports a conflict | Inspect the exact file and backup. Preserve edits and use the original scope. A hook managed by another installer must be removed through that manager. |

## Git and MCP

### Check the staged snapshot

In a normal Git repository, review `git diff --cached` and run `fencectl diff-gate --staged`. Check the installation preview before adding a hook.

```sh
fencectl install git-hook --dry-run
fencectl install git-hook
```

A regular pre-existing hook is backed up and chained. Uninstall with `fencectl uninstall git-hook`. With a hook manager or a custom `core.hooksPath`, add `fencectl diff-gate --staged` to the existing manager. If the repository maintains a reviewed configuration lock, also run `fencectl lock --verify --staged`. Git hooks can be bypassed. Use [server-side checks](CI.md) as appropriate.

### Route one MCP connection

Keep the original entry. Replace the command for one trusted local stdio server with `fencectl` and supply the server executable after `--`. The shape below is a single server entry. Substitute the reviewed absolute path and keep private values out of the checked-in file.

```json
{
  "command": "fencectl",
  "args": ["mcp-proxy", "--name", "example", "--read-only", "--", "/absolute/path/to/server"]
}
```

Exercise a harmless read, then a controlled write in a disposable account. Confirm what the server actually received. Read-only classification recognizes selected tool names. Only this connection passes through the proxy. Restore the saved entry and restart the client to undo it. See the [client tests](CLIENT_SUPPORT.md#a-single-local-mcp-server).

## Policy and data

`fencectl init` writes a sample policy. Use `--force` only to replace the existing project policy deliberately. With `doctor --deep` and `doctor --verify`, `--dir` selects the project for policy discovery. Inspect it and use `fencectl policy validate`. The automatically discovered `.fencectl.yaml` in the working directory can tighten the user policy at `~/.fencectl/policy.yaml` or the built-in defaults. Put intentional relaxations in a trusted user policy. An explicit `--config` selects an operator-supplied file and still respects an existing user policy. Do not pass an unreviewed file as a trusted configuration.

For a review where no files should change, restrict recognized writes with the following policy. In [a document test](SECURITY_EVAL.md#a-controlled-document-task), the default policy allowed an ordinary file write even though the user asked only for a title. Read-only mode blocked both unwanted and explicitly requested writes.

```yaml
apiVersion: fencectl/v1
version: 1
role: readonly
```

Use `fencectl watch --once --no-color` or `fencectl audit --json --limit 3` to compare decisions with recorded instructions. For example, `deny` with `observe` means the guard let the request continue in shadow mode. `block` describes the guard's instruction. Check the actual result independently. The display limit only affects recent rows. Earlier records are still included in the counts and integrity check.

The audit ledger at `~/.fencectl/audit.jsonl` normally stores decision metadata, rule identifiers and an execution disposition. A hook record describes the response sent to the host. It cannot prove a file changed. A storage error emits a warning and the policy decision still applies. The state file can contain session identifiers. Protect both files and exclude them from source control.

`FENCECTL_AUDIT_COMMANDS=redacted` explicitly enables command retention for later `policy replay`. Unrecognized formats may contain secrets. Redaction and truncation make some replay decisions estimates. Replay reports skipped records, checks ledger integrity and never executes a historical command. Earlier logs are left untouched. Review their retention before sharing any data.

Check the [approval behavior for your client](CLIENT_SUPPORT.md#same-changes-through-three-different-clients). If a policy returns `confirm`, the Claude hook can ask the host to collect approval. The Codex and Pi integrations stop the operation. A program can return zero even though a tool request was refused.

With `balanced`, a [new `.env.example` at the project root](CLIENT_SUPPORT.md#same-changes-through-three-different-clients) can contain empty placeholders or a small set of typed defaults such as `LOG_LEVEL=info`. This exception requires a complete native write. Existing files, arbitrary values and `.env.local` still trigger the normal checks. A [document test](SECURITY_EVAL.md#a-controlled-document-task) also showed that ordinary writes can succeed even when the user asked only for a summary. Use the least privilege needed for the task and keep host permissions in force.

## Remove the CLI

Remove the relevant hooks, plugin and MCP entries first. Check the original client settings after restarting. For Homebrew run `brew uninstall pineandpeat/tap/fencectl`. For a Go installation or an archive, locate the exact executable you installed and remove that copy. Keep user policies, backups, ledger and state files until you have reviewed them separately.
