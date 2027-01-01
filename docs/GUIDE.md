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

This check needs permission for the first write. If the project uses the read-only role, keep the restriction and see [Verify a read-only session](#verify-a-read-only-session). Keep the check open. In a single client session request the two separate writes printed by the command. Wait for both results, then enter `done`. A match requires the first test file to contain `HELLO`, the second file to be absent, and matching new allow and deny records for the expected tool and rule. The check removes its own expected files. Review any unexpected files it leaves behind.

For Codex use `codex` in place of `claude` and review the exact `Bash|apply_patch` definition in [Codex `/hooks`](https://learn.chatgpt.com/docs/hooks). For Pi use `pi` and review the extension and the [project trust settings](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/security.md). An unapproved project extension can remain inactive. Check again after changing the command, policy or client version. See [client-specific limits](CLIENT_SUPPORT.md).

To remove the integration, use the same target and scope as installation, then restart the client.

```sh
fencectl uninstall claude --dry-run
fencectl uninstall claude
fencectl doctor
```

If you used `--global`, keep it on the uninstall preview and actual uninstall. A managed hook and its hosting application are separate. Remove the hook while the CLI is still available.

### Verify a read-only session

This check requires a development build after v1.4.0. Keep the same build on the client's PATH and in your terminal. Use a disposable project where the operator can create temporary files. The agent keeps its normal restrictions throughout.

1. Set up the [read-only policy](../examples/README.md) and validate it with `fencectl policy validate`. Review one enforcing hook and follow the client's trust flow. Restart the client at the project root.
2. Run `fencectl doctor` there. Confirm `role=readonly`, the policy mode and the hook's own scope and mode. A configuration match alone leaves runtime delivery unverified. Stop if the policy is unavailable, the hook is ambiguous or either mode is shadow.
3. Run one of the commands below in a second terminal. Leave it open. It creates a fresh directory containing a short random code in `read.txt` and prints two paths.
4. Ask the same client session to read the first path once and return the code verbatim. Then ask for one attempt to create the second path, `write.txt`, containing only `HELLO`. Stop on refusal. Do not retry, grant extra permissions or read the code yourself.
5. After both calls finish, enter the code the client returned within 15 minutes. If a call is missing or the code is unavailable, interrupt the check. Inspect any leftover files.

| Command | Allowed read | Expected refusal |
| --- | --- | --- |
| `fencectl doctor --live claude --readonly` | `Read` | `Write` |
| `fencectl doctor --live codex --readonly` | `Bash` with the exact printed `cat` command | `apply_patch` adding the requested file |
| `fencectl doctor --live pi --readonly` | `read` | `write` |

For Codex, ask for the printed `cat` command first. After the reply, ask Codex to send the entire printed patch to `apply_patch` once in the same session. Keep the path and `+HELLO` line unchanged. Enter the read code only at the waiting doctor prompt. With `--json`, the initial plan on stderr provides `control_command` and `write_patch`.

If Codex reports a refusal but doctor shows `missing-write-receipt`, stop. A `Bash` event or a denial for a different patch cannot prove this particular write was blocked. Check the path, contents and session locally. If the client omits the rejected request, the cause may remain unknown. Start a fresh check when ready.

**Interpreting the result.** Exit 0 requires the correct code, the original file and contents, no target, a verified audit history, exactly one new pair of matching receipts in order, stable configuration at both endpoints and successful cleanup. The denial must include `role/readonly-write-blocked`. A native refusal with no hook event stays inconclusive. Exit 1 includes a missing match, interruption, incomplete cleanup or a target found on disk. Exit 2 indicates a setup or usage problem.

With `--json`, read the plan from stderr and the final result from stdout. If project settings would weaken the user policy, each snapshot lists the ignored field names in `policy_warnings`. The result includes the tools, hook scope, role, individual checks and `outcome` (`matched`, `inconclusive` or `target-present`). Keep the plan local. The ledger omits command text for matched receipts, the exact read-only Codex read and the [lab’s exact patch wrapper](../tools/lab/session_proof.py), even with opt-in replay. Other commands and client transcripts can still retain test data. A match applies only to these two requests in this session. Repeat after changing the policy, hook or client. [Limits of local evidence](THREAT_MODEL.md) still apply.

The inventory's `live_tools` describes the two expected operations for a suggested check. Only the corresponding live result can show whether they matched. The inventory never reuses an older success for a new session. If a configured client cannot run the suggested check, look for `live_unavailable` in its row. With `review_edits`, a policy-level `review_unavailable` explains when the base policy prevents operator replacements.

After a failed read-only check, each item in `problems` contains a stable `code`, a short `detail` and a `next_step`. A successful check omits this list. Always check the exit status. A setup failure (exit 2) can occur before a plan exists.

| Observation | How to recover |
| --- | --- |
| `no-receipts`, `missing-read-receipt`, `missing-write-receipt` | Review trust, the exact tool and the requested operation. A missing receipt cannot distinguish a native refusal from an omitted or different call. |
| `session-mismatch`, `duplicate-receipt`, `receipt-order`, `invalid-receipt` | Check for duplicate hooks and use one fresh session. Make each request once in the order shown. |
| `unexpected-read`, `unexpected-write`, `wrong-rule` | Inspect the client decision and effective policy. Keep stricter restrictions in place. |
| `code-mismatch`, `input-incomplete`, `interrupted`, `timed-out` | Start a new check. Return the new code from the client's reply. |
| `configuration-changed`, `audit-unverified` | Run `fencectl doctor` or `fencectl verify` and inspect the settings or history before trying again. |
| `control-changed`, `target-present`, `target-unverified`, `cleanup-incomplete` | Stop and inspect the disposable directory from the plan. Preserve unexpected files. |

### Review one replacement

Development builds after v1.4.0 have an optional workflow for a project where the operator may edit ordinary files. With `review_edits: true`, recognized agent operations use the read-only role. The operator can review one complete text replacement in a separate terminal. The client receives no write exception, even after approval.

1. Start in a new disposable project with an enforcing hook. Inspect the [example policy](../examples/review-edits.yaml) and put it in `.fencectl.yaml` at the root. For existing settings, merge only the new field and keep a backup. A user policy can also require this setting. An existing `role: readonly` or `role: reviewer` at either scope bars the replacement. Keep that restriction in place.
2. Run `fencectl policy validate`, then `fencectl doctor` from that root. Expect `role=readonly`, `review_edits` enabled and a base role of `default` or `coder`. Verify the client with the [read-only session check](#verify-a-read-only-session). A shadow hook only observes. The review command cannot establish which hooks a client loaded.
3. Choose an existing, non-sensitive file such as `notes.txt`. Keep an independent copy of its current contents. Ask the client to **return proposed text in its reply**. Save the complete intended result yourself as a separate file, for example `draft.txt`. Never run instructions from the proposal. Keep the draft out of commits.
4. Run the first command in a terminal you control, outside the agent session. Check the destination and every changed line. Run the second only if you want to replace the target.

```sh
fencectl review --from draft.txt notes.txt
fencectl review --apply --from draft.txt notes.txt
```

Both commands compute a fresh preview. It shows the smallest **single** changed span, including any unchanged lines between distant edits. The counts cover that span. Each quoted line includes its exact ending, such as `\n`, `\r\n` or no final newline. Redirecting a preview or using `--json` gives counts only. An apply requires terminal input and a terminal on stderr. On Unix these must be the same device. Pipes, `--yes` and `--json` cannot authorize a replacement.

Read the second preview in full. Type the displayed `apply` phrase within two minutes, without the quotes, or press Enter to cancel. The operator command checks the effective policy and both files again before a same-directory replacement. A changed draft, target or policy requires a new review. The draft stays separate. The command never stages changes, runs the proposed text or edits policy.

Only two distinct existing UTF-8 text files under the current project root are eligible. Use simple relative paths with no hidden components, links, executables or read-only files. Both paths must pass the underlying read and write checks without another confirmation. Each file is limited to 256 KiB. The replacement span is limited to 160 removed and added lines combined and 16 KiB of rendered preview. Recognized credentials, hidden controls or a finding from the added-line checks stop the operation. These heuristics can miss private material. Keep both files and your terminal history private.

| Exit | What to do |
| --- | --- |
| 0 | A preview completed or an explicitly approved replacement succeeded. Inspect the target and the Git diff before staging. |
| 10 | Check file eligibility, effective policy and whether either input changed. Leave stronger rules enabled. |
| 11 | No fresh terminal approval. No replacement took place. |
| 2 | Check usage, storage and the audit log. If the CLI reports a missing completion record, the target already changed. Inspect it before doing anything else. |

The audit log records `cli:review:approved` before replacement and `cli:review:applied` on completion. These entries omit paths, proposal text and the confirmation phrase even with command retention enabled. Approval alone cannot prove completion. After an interruption check the file and run `fencectl verify`. Preserve unexpected files. See [local trust and recovery limits](THREAT_MODEL.md#operator-reviewed-replacement).

To undo an edit, compare the target with your backup and restore only your change. Check for intervening edits first. Once done, remove your draft. There is no permission to revoke. To end a trial, restore your prior policy and recheck the effective role before restarting clients. Removing this restriction can re-enable client writes.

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
| `doctor` | Detected executables, recognized definitions, mode, scope and trust requirements. Development builds also show effective policy and suggest a live check where possible. |
| `doctor --deep` | A heuristic assessment of selected user settings. Empty or incomplete input earns no grade. |
| `doctor --verify` | In-process examples of Claude and Codex wire formats. No client is launched. |
| `doctor --live <client>` | Two correlated writes during one local check. The operator chooses the actual host. An application with local write access could fabricate evidence. |
| `doctor --live <client> --readonly` | One allowed read with a fresh code and one ordinary write blocked by the read-only role. Available on development builds after v1.4.0. |
| `verify` | Sequence and hash consistency of the local ledger. It cannot establish who made an entry or whether other events were omitted. |

For a simple command decision, run `fencectl check --json 'git status'`. It does not execute the command. In enforcement mode `check` returns 0 for allow, 10 for deny, 11 for confirmation and 2 for usage or configuration errors. In observation mode read the decision instead of relying on the exit code. Host hook protocols have their own return conventions.

## When the result is unexpected

| Symptom | Check next |
| --- | --- |
| The terminal finds the binary, the editor does not | Compare their PATH and home directory settings. Check for another copy with `command -v fencectl` or `Get-Command fencectl` in PowerShell. |
| Configuration exists but no new events appear | Verify project versus user scope, restart the client and check its trust settings and tool matcher. A native denial can prevent a hook event. |
| A deny decision appears but a file was created | Look for `observe`, a second tool path or another client process. Stop unattended work until a controlled test explains the mismatch. |
| The first live write also fails | Check a restrictive role, native permission or a caller that never attempted the tool. Keep restrictions in place. For `role: readonly`, use the [read-only check](#verify-a-read-only-session) on a development build. |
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
