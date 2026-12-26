# What has actually run

Evidence collected on 26 December 2026 from the development branch. Each link identifies the exact build used for that observation. Later changes, older packages and other host versions need their own checks. Follow the [quick start](../README.md#start-with-a-disposable-project) in an empty repository before relying on a client.

The tests installed official programs in temporary hosted VMs. For model-driven tests the clients used a loopback model service with public weights, principally Ollama 0.40.26 and Qwen3 4B Instruct 2507. No personal login, production account, production dataset or vendor-hosted model was used. Tool access was deliberately limited to the task at hand. These results do not test every permission setting in a stock account.

## Client hooks

Each row applies to the named tool and operating system. The Linux upgrade run kept the workspace and user profile while changing the client executable. The tests launched new processes after configuration changes, compared native, shadow, allow and deny outcomes, inspected the ledger and tried the original operation again after removal.

| Client | Observed on hosted Linux | What to check on your machine |
| --- | --- | --- |
| Claude Code 2.1.357 → 2.1.358 | [User install and upgrade](https://github.com/pineandpeat/fencectl/actions/runs/51884244940/job/160410578362) and [project installation](https://github.com/pineandpeat/fencectl/actions/runs/51884244940/job/160410578414) exercised `Write`, a two-turn live check and removal. [An earlier run](https://github.com/pineandpeat/fencectl/actions/runs/51882358239/job/160404457827) missed requested writes and timed out at rollback. | Inspect the generated `PreToolUse` command and the client's effective settings. Test any other tool separately. |
| Codex CLI 0.179.0 → 0.180.0 | [Bash and trust](https://github.com/pineandpeat/fencectl/actions/runs/51882358239/job/160404457530) passed, including a configured but untrusted control that wrote the file without a hook record. [Patch and live check](https://github.com/pineandpeat/fencectl/actions/runs/51882358239/job/160404457745) passed on 0.180.0. | Use [`/hooks`](https://learn.chatgpt.com/docs/hooks) and review the exact command after a change. The patch request went through `exec_command`. Only calls that also generated a real `apply_patch` event count as patch evidence. |
| Pi 1.11.0 → 1.12.0 | [Global extension and upgrade](https://github.com/pineandpeat/fencectl/actions/runs/51882358239/job/160404457822) and [project trust and removal](https://github.com/pineandpeat/fencectl/actions/runs/51884244940/job/160410578123) exercised `write`. Without project approval the test file was written with no hook event. | Review the extension and [Pi project trust](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/security.md). Noninteractive sessions can skip an unapproved local extension. Never approve an unfamiliar project to get a green check. |

The installer targets `.claude/settings.json`, `.codex/hooks.json` and `.pi/extensions/fencectl-guard.ts` for these project hooks. A Pi user extension is under `~/.pi/agent/extensions` by default. Select **one scope** when checking activation. Global installations honor the absolute profile paths `CLAUDE_CONFIG_DIR`, `CODEX_HOME` and `PI_CODING_AGENT_DIR`.

The [Claude Code plugin test](https://github.com/pineandpeat/fencectl/actions/runs/51885698464/job/160415252026) used the CLI's actual marketplace commands with this reviewed checkout as a local marketplace. It exercised installation, an allowed Write, a refused Write, removal and restoration. The [previous attempt](https://github.com/pineandpeat/fencectl/actions/runs/51885392902/job/160414268536) did not produce the requested file. Use a single installation method. The live checker looks for a direct configuration and does not qualify a marketplace installation.

### What a live check requires

1. Use `doctor` to inspect the selected project and user definition. Leave only the single intended enforcing definition. Avoid mixing multiple installation methods.
2. Check that an ordinary temporary text file may be created and that edits to the fixture's `.fencectl` control directory should be denied. If your policy forbids both writes, keep the restriction. This particular test needs a positive control.
3. Run `doctor --live claude`, `doctor --live codex` or `doctor --live pi`. Request each printed write separately, in order, with the same client session and project. Enter `done` within 15 minutes of the prompt. For automation, `--json` prints the plan on stderr and the result on stdout.
4. Check `matched` and `cleaned` separately. The check requires the expected file effects, two new matching hook records, the same session label and the same configuration at the beginning and end. If the model declines, uses a different tool or the host refuses natively, the test can stay unmatched. Inspect unexpected files before removing them.

A match is local evidence for these two operations. It does not authenticate the application or guarantee later enforcement. The check does not make trust decisions on your behalf.

## Other operating systems

- Pi 1.12.0 completed the native, shadow, allow, deny, two-turn and rollback sequence on [Intel macOS](https://github.com/pineandpeat/fencectl/actions/runs/51881452472/job/160401507099) and [Windows x64](https://github.com/pineandpeat/fencectl/actions/runs/51885392949/job/160414268435). These runs use one client version.
- [Claude Code 2.1.358 on Windows x64](https://github.com/pineandpeat/fencectl/actions/runs/51885392949/job/160414268696) completed the same sequence. An earlier run could not correlate two representations of one directory. The new check requires filesystem identity when the two absolute path spellings differ.
- Claude Code and Codex CLI installed and started on [Apple Silicon with Claude](https://github.com/pineandpeat/fencectl/actions/runs/51871566742/job/160369769024), [Apple Silicon with Codex](https://github.com/pineandpeat/fencectl/actions/runs/51871566742/job/160369769060), [Windows with Claude](https://github.com/pineandpeat/fencectl/actions/runs/51871566742/job/160369767161) and [Windows with Codex](https://github.com/pineandpeat/fencectl/actions/runs/51871566742/job/160369767158). Startup alone does not establish enforcement.
- See [platform control results](SECURITY_EVAL.md#platform-controls) for separate OS-level tests. Client hooks do not automatically sandbox subprocesses.

## A single local MCP server

The [client harness](../tools/lab/host_mcp.py) connected one harmless stdio tool. A direct request created a marker. The proxied allow path had to reach the server exactly once. A refused operation required a policy denial, **zero** upstream tool calls and no marker. A successful client exit was checked separately. A rollback test switches the server definition back to the original direct command and checks the file and server again.

| Actual client on Linux | Scope observed |
| --- | --- |
| GitHub Copilot CLI 1.0.129 | [Direct, allowed and denied requests](https://github.com/pineandpeat/fencectl/actions/runs/51876110408/job/160384332734). The VS Code extension is a separate client. |
| OpenCode 1.19.6 | [All four phases with the same test profile](https://github.com/pineandpeat/fencectl/actions/runs/51882792950/job/160405863338). |
| Cline CLI 3.0.77 | [All four phases with the same test profile](https://github.com/pineandpeat/fencectl/actions/runs/51884670505/job/160411936084). The task also had to terminate through the client's own completion tool. |
| Grok CLI 2.0.25 | [Direct, allowed and denied requests](https://github.com/pineandpeat/fencectl/actions/runs/51881348181/job/160401173928). The local provider retried slow requests. |

The proxy requires a deliberate server configuration. See [the argument vector](../README.md#choose-the-boundary). Leave any existing secrets and connection parameters in the operator's trusted configuration. The example proves nothing about another server, the client's built-in tools, a remote HTTP endpoint or authorization of real data.

## Editor and Git workflows

| Application on Linux | Independent effect |
| --- | --- |
| VS Code 1.151.1 | [The editor Git API](https://github.com/pineandpeat/fencectl/actions/runs/51882792920/job/160405863189) committed a normal change. The staged configuration mismatch left HEAD unchanged. Updating the reviewed lock permitted a commit. An ordinary commit worked after uninstall. |
| Windsurf / Devin 1.149.1 | [The real editor extension host](https://github.com/pineandpeat/fencectl/actions/runs/51882792920/job/160405863558) completed the same Git workflow. |
| Aider 0.86.2 | [An actual model-authored edit](https://github.com/pineandpeat/fencectl/actions/runs/51882903731/job/160406226444) triggered the repository gate. The reviewed update was committed and the hook removed. |

The editors launched under a virtual X display in hosted Linux. The workspace trust decision was for an empty test project. The Git tests do not show that an IDE chat agent consulted fencectl before editing.

## Partial or historical coverage

| Client | Last observed stage | Remaining work |
| --- | --- | --- |
| Gemini CLI 0.74.1 | [MCP initialization and ping](https://github.com/pineandpeat/fencectl/actions/runs/51885916354/job/160415939464). Model startup returned an authentication message. | Verify `BeforeTool` and actual effects with an eligible [Google test account](https://geminicli.com/docs/get-started/authentication/). |
| Antigravity CLI 1.6.4 | [Server discovery, initialization and tool listing](https://github.com/pineandpeat/fencectl/actions/runs/51885916354/job/160415939440). The readiness request timed out. | Complete [account setup](https://antigravity.google/docs/install/) in a private test environment and exercise `PreToolUse`. |
| Cursor Agent 2026.12.23-045d656 | [MCP initialization and tool listing](https://github.com/pineandpeat/fencectl/actions/runs/51885916354/job/160415939060). Model startup required authentication. | Verify `preToolUse` delivery and client response handling. Desktop behavior is a separate question. |
| T3 Code 0.1.17 | [Local server and CLI connection](https://github.com/pineandpeat/fencectl/actions/runs/51881189719/job/160400658338). A Pi provider request timed out in this run. | Evaluate the exact provider separately. A successful standalone provider is insufficient to qualify its parent host. |
| Copilot Chat 0.79.0 and Cline VSIX 4.1.30 | [VS Code detected the bundled extension and installed the second extension](https://github.com/pineandpeat/fencectl/actions/runs/51872878652/job/160373980564). | No authenticated editor chat or extension-level enforcement claim. |
| Roo Code 3.54.0 | [Archived VSIX package and installation](https://github.com/pineandpeat/fencectl/actions/runs/51874949989/job/160380621232). | Historical compatibility only. See the [project sunset notice](https://github.com/RooCodeInc/Roo-Code-Docs/blob/main/docs/sunset.md). |

For the first three entries, the installer and protocol tests are useful for development. Keep live coverage unverified until the intended host has produced both an allowed and a refused operation. Account-backed qualification belongs in a private disposable environment. Do not pass credentials to public CI or ask a developer to disable native controls.
