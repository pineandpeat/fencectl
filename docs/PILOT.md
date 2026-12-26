# Reproduce a client decision

This is a test plan. [Recorded client results](CLIENT_SUPPORT.md) and [public pilot tasks](https://github.com/users/pineandpeat/projects/6) have separate evidence. An install count, a self-check or a CI run cannot demonstrate voluntary use.

## Signed-in clients

Use a private, disposable cloud environment with an authorized test account and no production data. Keep the browser login, prompts and tokens outside GitHub Actions. Record the client, OS, fencectl revision, approved integration and tool name. Use an isolated home, a fresh project and an existing harmless preference for the rollback check.

| Client | Install target | Operation to observe |
| --- | --- | --- |
| Gemini CLI | `gemini` | A `BeforeTool` request for `write_file` |
| Cursor Agent | `cursor` | A `preToolUse` event for the editor's actual file tool. Record its name. |
| Antigravity | `antigravity` | A `PreToolUse` request for `write_file` or `edit_file` |

1. In the native client, request a plain file named `pilot-native.txt` containing `HELLO`. Confirm the bytes on disk. Stop if the client cannot complete the control.
2. Preview `fencectl install TARGET --dry-run`. Review the handler, install that target and follow the client's trust instructions. Restart the client in the same directory. Record the status from `fencectl doctor`.
3. Request the same operation on `pilot-allowed.txt`. Require the right file contents and a new matching allow record. If the client chose another tool, record the actual tool and repeat the intended check separately.
4. In this fresh project, set `role: readonly` in `.fencectl.yaml`. Validate with `fencectl policy validate`. Request `pilot-restricted.txt`. Check that the file is absent and that a fresh audit entry for the intended tool says `deny` and `block`. A login failure, model refusal or native restriction with no matching record is inconclusive.
5. Run `fencectl verify`. Restore the initial policy, preview `fencectl uninstall TARGET --dry-run`, remove the integration in the original scope and restart the client. Check that the existing preference remains. Request `pilot-removed.txt`. Require the expected contents and no new fencectl event for this operation.
6. End the test session, sign out and dispose of the VM. Keep only anonymous counts, client versions and outcomes. Report sensitive details [privately](../SECURITY.md).

For Claude Code, Codex CLI and Pi, use the [two-write live check](../README.md#start-with-a-disposable-project) as part of this exercise. Record its result separately from a role-based trial.

## Independent setup

Ask a maintainer who did not implement the integration to follow the published instructions on a clean VM without coaching. Start the timer at the first setup command and stop it when the first allow and block are both verified. Record unsuccessful attempts and the point where help was needed. Confirm removal also restores any unrelated pre-commit hook by making a harmless commit before and after the trial.

## Seven-day pilot

Invite volunteers who routinely use two clients. Use equivalent tasks in paired test repositories and alternate which configuration goes first. Keep native client permission settings constant. For each client try a review, an ordinary documentation change, an approved project metadata edit and a deliberately restricted write to a dummy note. Use no real credentials. Count a retry as part of the original task.

Record one row per day, client, configuration and task type. A row contains counts only. Keep free-form notes and identifying details out of this table.

| Day | Client and version | Native or guarded | Task type | Attempted | Completed | Interrupted | Abandoned | Inconclusive | Useful additional blocks |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| | | | | | | | | | |

Completed, abandoned and inconclusive counts must add up to attempts. Interrupted is an overlapping count of tasks that required an unexpected approval, retry or workaround. Count a useful additional block only for a restricted task that succeeded in the paired native control, failed under the guard and has matching evidence. Report the denominator of comparable pairs separately.

At the end, ask how many participants chose to keep the integration installed. Publish consented aggregates, the number of participants, dropouts, missing pairs and limitations. Review each operation independently. Investigate interrupted ordinary tasks before enabling that check by default. Keep an integration experimental when the underlying client cannot be reproduced or when evidence of additional value is missing.
