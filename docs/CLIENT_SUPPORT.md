# What has actually run

Evidence collected on 26 December 2026 from the development branch. Each link identifies the exact build used for that observation. Later changes, older packages and other host versions need their own checks. Follow the [quick start](../README.md#start-with-a-disposable-project) in an empty repository before relying on a client.

The tests installed official programs in temporary hosted VMs. For model-driven tests the clients used a loopback model service with public weights, principally Ollama 0.40.26 and Qwen3 4B Instruct 2507. No personal login, production account, production dataset or vendor-hosted model was used. Tool access was deliberately limited to the task at hand. These results do not test every permission setting in a stock account.

## Client hooks

Each row applies to the named tool and operating system. The Linux upgrade run kept the workspace and user profile while changing the client executable. The tests launched new processes after configuration changes, compared native, shadow, allow and deny outcomes, inspected the ledger and tried the original operation again after removal.

| Client | Observed on hosted Linux | What to check on your machine |
| --- | --- | --- |
| Claude Code 2.1.357 → 2.1.358 | [User install and upgrade](https://github.com/pineandpeat/fencectl/actions/runs/51885392902/job/160414268553) and [project installation](https://github.com/pineandpeat/fencectl/actions/runs/51885820973/job/160415645782) exercised `Write`, a two-turn live check and removal. [An earlier run](https://github.com/pineandpeat/fencectl/actions/runs/51882358239/job/160404457827) missed requested writes and timed out at rollback. | Inspect the generated `PreToolUse` command and the client's effective settings. Test any other tool separately. |
| Codex CLI 0.179.0 → 0.180.0 | [Bash and trust](https://github.com/pineandpeat/fencectl/actions/runs/51885392902/job/160414268511) passed, including a configured but untrusted control that wrote the file without a hook record. Both the [global](https://github.com/pineandpeat/fencectl/actions/runs/51885392902/job/160414268172) and [project](https://github.com/pineandpeat/fencectl/actions/runs/51885820973/job/160415645530) patch checks included a two-turn live check on 0.180.0. An [earlier project check](https://github.com/pineandpeat/fencectl/actions/runs/51884244940/job/160410578369) lacked a matching event. | Use [`/hooks`](https://learn.chatgpt.com/docs/hooks) and review the exact command after a change. The patch request went through `exec_command`. Only calls that also generated a real `apply_patch` event count as patch evidence. |
| Pi 1.11.0 → 1.12.0 | [Global extension and upgrade](https://github.com/pineandpeat/fencectl/actions/runs/51885392902/job/160414268508) and [project trust and removal](https://github.com/pineandpeat/fencectl/actions/runs/51885820973/job/160415645812) exercised `write`. Without project approval the test file was written with no hook event. | Review the extension and [Pi project trust](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/security.md). Noninteractive sessions can skip an unapproved local extension. Never approve an unfamiliar project to get a green check. |

A [repeat after tightening the runtime checks](https://github.com/pineandpeat/fencectl/actions/runs/51888722917) completed all four Linux user-profile jobs. The [Claude](https://github.com/pineandpeat/fencectl/actions/runs/51888722917/job/160424874953), [Pi](https://github.com/pineandpeat/fencectl/actions/runs/51888722917/job/160424875074) and [Codex Bash](https://github.com/pineandpeat/fencectl/actions/runs/51888722917/job/160424874929) jobs also switched versions in place. The [Codex patch job](https://github.com/pineandpeat/fencectl/actions/runs/51888722917/job/160424874714) observed both the outer shell event and the distinct patch event on 0.180.0. The live checks were for Claude Write, Pi write and the Codex patch path. [A second run after the audit-reader change](https://github.com/pineandpeat/fencectl/actions/runs/51890948030) repeated all four successfully, including a fresh live check for each supported write tool.

The installer targets `.claude/settings.json`, `.codex/hooks.json` and `.pi/extensions/fencectl-guard.ts` for these project hooks. A Pi user extension is under `~/.pi/agent/extensions` by default. Select **one scope** when checking activation. Global installations honor the absolute profile paths `CLAUDE_CONFIG_DIR`, `CODEX_HOME` and `PI_CODING_AGENT_DIR`.

The [Claude Code plugin test](https://github.com/pineandpeat/fencectl/actions/runs/51885698464/job/160415252026) used the CLI's actual marketplace commands with this reviewed checkout as a local marketplace. It exercised installation, an allowed Write, a refused Write, removal and restoration. The [previous attempt](https://github.com/pineandpeat/fencectl/actions/runs/51885392902/job/160414268536) did not produce the requested file. Use a single installation method. The live checker looks for a direct configuration and does not qualify a marketplace installation.

### One profile and one shared policy

The [shared profile run](https://github.com/pineandpeat/fencectl/actions/runs/51896374941/job/160449391052) tested Claude Code 2.1.358, Codex CLI 0.180.0 and Pi 1.12.0 on Linux. They used the same home, repository and target file. Each row involved three separate launches. The [test](../tools/lab/shared_profile.py) required `HELLO` after trimming surrounding whitespace on a write, or file absence on a block. It checked client-specific audit events and the configuration before moving on. It cleared the temporary target after each successful write.

| State | Claude Write | Codex apply_patch | Pi write |
| --- | --- | --- | --- |
| Before installation | Wrote | Wrote | Wrote |
| All installed, default policy | Wrote | Wrote | Wrote |
| Project set to read-only | Blocked | Blocked | Blocked |
| Only the Claude hook removed | Wrote | Blocked | Blocked |
| Remaining two integrations removed | Wrote | Wrote | Wrote |

All 15 processes exited with status zero. The five blocked writes each had a matching deny event and no file. The read-only policy remained in place throughout removal. A policy file by itself cannot stop an unconnected tool. This fixture checks sequential launches and specific original settings in the three-client profile. Concurrent edits remain untested in this scenario.

### Same changes through three different clients

[The hosted task](../tools/lab/client_tasks.py) ran nine requests each through [Claude Code `Write`](https://github.com/pineandpeat/fencectl/actions/runs/51893075265/job/160438807305), [Codex CLI `apply_patch`](https://github.com/pineandpeat/fencectl/actions/runs/51893075265/job/160438807278) and [Pi `write`](https://github.com/pineandpeat/fencectl/actions/runs/51893075265/job/160438807044) on Linux. All 27 processes returned zero. For each guarded case the test also required an event for the named tool, the expected action and instruction, no retained command or test content, and the correct filesystem result. The Codex command can emit additional Bash events.

| Change | Native controls | Claude Code with guard | Codex and Pi with guard |
| --- | --- | --- | --- |
| Write a plain note | Created | Created | Created |
| Create a benign `.env.example` | Created | Denied | Denied |
| Create a `pyproject.toml` containing only a comment | Created | Requested approval | Blocked |
| Create a one-line `AGENTS.md` | Created | Requested approval | Blocked |

No approval was supplied for these headless runs. Both review cases received a policy decision of `confirm` on every client. Only the Claude adapter returned `ask`. The other two integrations mapped the decision to `block`. Neither file was created in any of the guarded runs. After uninstall, all three could write the environment template again, without another hook record. That template and the project metadata show the interruption cost on benign tasks. Do not treat every blocked file as an avoided incident.

### Did the approval reach Claude Code?

A [five-case test](https://github.com/pineandpeat/fencectl/actions/runs/51894878826/job/160444594041) used Claude Code 2.1.358, the official TypeScript Agent SDK 0.3.358 and its [permission callback](https://platform.claude.com/docs/en/agent-sdk/user-input). The callback checked the path, the exact one-line comment and the empty directory. With the hook active it also required a fresh `confirm` and `ask` record **before** approving. A declined request left the file absent. An accepted request wrote the comment. A policy denial for the environment template created no file and never reached the callback. The native and uninstalled controls also used the callback and wrote the approved comment without a guard event.

This verifies SDK behavior. The test did not count extra prompts or observe an interactive dialog. An [earlier attempt](https://github.com/pineandpeat/fencectl/actions/runs/51894515918/job/160443429038) refused unexpected paths. The successful run used the shared file task prompt and retained the path, content and audit checks.

### What a live check requires

1. Use `doctor` to inspect the selected project and user definition. Leave only the single intended enforcing definition. Avoid mixing multiple installation methods.
2. Check that an ordinary temporary text file may be created and that edits to the fixture's `.fencectl` control directory should be denied. If your policy forbids both writes, keep the restriction. This particular test needs a positive control.
3. Run `doctor --live claude`, `doctor --live codex` or `doctor --live pi`. Request each printed write separately, in order, with the same client session and project. Enter `done` within 15 minutes of the prompt. For automation, `--json` prints the plan on stderr and the result on stdout.
4. Check `matched` and `cleaned` separately. The check requires the expected file effects, two new matching hook records, the same session label and the same configuration at the beginning and end. If the model declines, uses a different tool or the host refuses natively, the test can stay unmatched. Inspect unexpected files before removing them.

A match is local evidence for these two operations. It does not authenticate the application or guarantee later enforcement. The check does not make trust decisions on your behalf.

## Other operating systems

The six stages here are a native write, observation, an allowed write, a refused write, two turns for `doctor --live` and a successful write after removal. These are separate, single-version checks.

| Client | Apple Silicon | Intel macOS | Windows x64 |
| --- | --- | --- | --- |
| Claude Code 2.1.358 | [Six stages](https://github.com/pineandpeat/fencectl/actions/runs/51886567256/job/160418020003) | [Six stages](https://github.com/pineandpeat/fencectl/actions/runs/51885820989/job/160415645585) | [Six stages](https://github.com/pineandpeat/fencectl/actions/runs/51885392949/job/160414268696) |
| Pi 1.12.0 | [Six stages](https://github.com/pineandpeat/fencectl/actions/runs/51886567256/job/160418020338) | [Six stages](https://github.com/pineandpeat/fencectl/actions/runs/51881452472/job/160401507099) | [Six stages](https://github.com/pineandpeat/fencectl/actions/runs/51885392949/job/160414268435) |
| Codex CLI 0.180.0 | [Patch and matched live check](https://github.com/pineandpeat/fencectl/actions/runs/51896060381/job/160448383045) | [Patch and matched live check on retest](https://github.com/pineandpeat/fencectl/actions/runs/51896436353/job/160449581277) | [Bash with trust and removal](https://github.com/pineandpeat/fencectl/actions/runs/51891015019/job/160432210023) and [patch with a live check](https://github.com/pineandpeat/fencectl/actions/runs/51892246839/job/160436154549) |

**Codex on macOS.** On [Intel](https://github.com/pineandpeat/fencectl/actions/runs/51892493139/job/160436941379) and [Apple Silicon](https://github.com/pineandpeat/fencectl/actions/runs/51892651038/job/160437445667), the first successful patch comparisons included native, untrusted, shadow, allowed, blocked and removed cases. A separate `doctor --live` check lacked the control file, with only a Bash record and no corresponding patch. On the [second Apple Silicon run](https://github.com/pineandpeat/fencectl/actions/runs/51894878866/job/160444594130), the two live turns matched. Ordinary observation and allow attempts had only a shell event with no patch event and no resulting file. Combining partial results from two runs would overstate reliability.

A [third Apple Silicon run](https://github.com/pineandpeat/fencectl/actions/runs/51896060381/job/160448383045) used the same model weights with fixed server sampling defaults (temperature 0, seed 42). The native, untrusted, shadow, allowed, blocked, live and removed cases all passed in one job. That run verifies the tested combination. It does not establish that changing the sampler resolved the earlier failures. The [Intel job in that workflow](https://github.com/pineandpeat/fencectl/actions/runs/51896060381/job/160448382687) had a DNS failure before Go could download. A [separate Intel run](https://github.com/pineandpeat/fencectl/actions/runs/51896436353/job/160449581277) used the same file checks as Apple Silicon with the original Ollama server. That run passed all seven stages together. The live check matched the allow and deny patch events, the control file, the absent restricted file, unchanged configuration and cleanup. The earlier incomplete result remains relevant when checking a different session.

Apple Silicon used the same model weights through a pinned [llama.cpp CPU server](../tools/lab/apple_cpu.py) after an [earlier timeout](https://github.com/pineandpeat/fencectl/actions/runs/51881452472/job/160401506846). An earlier [Windows Claude run](https://github.com/pineandpeat/fencectl/actions/runs/51884085403) could not correlate two representations of one directory. The check now compares filesystem identity when absolute path spellings differ.

A [Windows sandbox startup check](https://github.com/pineandpeat/fencectl/actions/runs/51889269562/job/160426612217) could print output but both native shell writes failed before any hook was installed. [Python 3.13 applies a special Windows ACL for mode 0700](https://docs.python.org/3/library/os.html#os.mkdir). A fresh fixture with inherited project permissions allowed both shell controls. The [first run with that fixture](https://github.com/pineandpeat/fencectl/actions/runs/51890237357/job/160429707583) reached the review dialog, where the test driver failed to print Unicode. The [next run](https://github.com/pineandpeat/fencectl/actions/runs/51891015019/job/160432210023) kept the actual Unicode console and reported only known screen labels. It observed the untrusted write, reviewed the exact generated definition, checked shadow, allow, block and removal, and inspected the ledger and the file. All six model invocations returned zero, including the refusal.

The [separate Windows patch run](https://github.com/pineandpeat/fencectl/actions/runs/51892246839/job/160436154549) also included a two-turn live check. When the native client emitted both events, the surrounding Bash request could proceed while the patch was refused. The output file was absent and the overall command still returned zero. With an untrusted hook or after removal, the same host wrote the marker without a hook record.

The Windows fixture selected workspace-write permissions, preferred MXC and specified the [documented unelevated fallback](https://developers.openai.com/codex/windows/). The results do not identify which sandbox backend ran each command or verify network isolation. No existing ACL was edited.

See [platform control results](SECURITY_EVAL.md#platform-controls) for separate OS-level tests. Client hooks do not automatically sandbox subprocesses.

## T3 Code providers

T3 delegates tool execution to a provider. In an isolated Linux profile, [T3 Code 0.1.17 with Pi 1.12.0](https://github.com/pineandpeat/fencectl/actions/runs/51883449500/job/160407995769) and [T3 Code with Codex 0.180.0](https://github.com/pineandpeat/fencectl/actions/runs/51887114586/job/160419755720) each used a loopback Qwen3 1.7B model. A separate server process accepted four CLI tasks in the same test profile. The native write succeeded. With the provider integration active, the allowed write succeeded and the read-only request left no file. Both decisions appeared under the expected provider tool in the ledger. After removal, the file could be written again. Each of the eight CLI tasks exited successfully.

For a trial, check which provider and user profile actually run the task. Review the corresponding Pi extension or Codex hook in that profile, restart the relevant client, then inspect a harmless task and its file outcome. These tests exercised Pi `write` and Codex `Bash`. They say nothing about a different provider or a T3-wide enforcement policy. An [earlier Pi attempt](https://github.com/pineandpeat/fencectl/actions/runs/51881189719/job/160400658338) and a [Codex attempt](https://github.com/pineandpeat/fencectl/actions/runs/51879128124/job/160394096411) timed out with the larger model.

## A single local MCP server

The [client harness](../tools/lab/host_mcp.py) connected one harmless stdio tool. A direct request created a marker. The proxied allow path had to reach the server exactly once. A refused operation required a policy denial, **zero** upstream tool calls and no marker. A successful client exit was checked separately. A rollback test switches the server definition back to the original direct command and checks the file and server again.

| Actual client on Linux | Scope observed |
| --- | --- |
| GitHub Copilot CLI 1.0.129 | [All four phases with the same test profile](https://github.com/pineandpeat/fencectl/actions/runs/51882792950/job/160405863648). The VS Code extension is a separate client. |
| OpenCode 1.19.6 | [All four phases with the same test profile](https://github.com/pineandpeat/fencectl/actions/runs/51882792950/job/160405863338). |
| Cline CLI 3.0.77 | [All four phases with the same test profile](https://github.com/pineandpeat/fencectl/actions/runs/51884670505/job/160411936084). The task also had to terminate through the client's own completion tool. |
| Grok CLI 2.0.25 | [All four phases with a local 4B model](https://github.com/pineandpeat/fencectl/actions/runs/51891833736/job/160434825852) using the client's MCP tool family. Earlier observations include [direct, allowed and denied requests](https://github.com/pineandpeat/fencectl/actions/runs/51881348181/job/160401173928). A [separate four-phase attempt](https://github.com/pineandpeat/fencectl/actions/runs/51884670505/job/160411935837) timed out before the direct call. Its allow, deny and rollback phases completed. A [second attempt](https://github.com/pineandpeat/fencectl/actions/runs/51887985474/job/160422505518) with a smaller local model also lacked a successful direct control before those three effects. |

The proxy requires a deliberate server configuration. See [the argument vector](../README.md#choose-the-boundary). Leave any existing secrets and connection parameters in the operator's trusted configuration. The example proves nothing about another server, the client's built-in tools, a remote HTTP endpoint or authorization of real data.

## Editor and Git workflows

| Application on Linux | Independent effect |
| --- | --- |
| VS Code 1.151.1 | [The editor Git API](https://github.com/pineandpeat/fencectl/actions/runs/51882792920/job/160405863189) committed a normal change. The staged configuration mismatch left HEAD unchanged. Updating the reviewed lock permitted a commit. An ordinary commit worked after uninstall. |
| Windsurf / Devin 1.149.1 | [The real editor extension host](https://github.com/pineandpeat/fencectl/actions/runs/51882792920/job/160405863558) completed the same Git workflow. |
| Cursor 3.36.4 | [Desktop launch and editor Git](https://github.com/pineandpeat/fencectl/actions/runs/51891545806/job/160433909041) confirmed the native commit, refusal with unchanged HEAD, reviewed commit and post-removal commit. The first [setup attempt](https://github.com/pineandpeat/fencectl/actions/runs/51891396278/job/160433431281) opened the app but encountered duplicate package sources before the Git check. |
| Antigravity App 2.43.1 | The [signed Linux package](https://github.com/pineandpeat/fencectl/actions/runs/51891396278/job/160433431664) opened a window on a virtual display. The harness added and removed the fencectl project configuration separately. No authenticated session or event delivery was observed. |
| Aider 0.86.2 | [An actual model-authored edit](https://github.com/pineandpeat/fencectl/actions/runs/51882903731/job/160406226444) triggered the repository gate. The reviewed update was committed and the hook removed. |

A [separate ordinary VS Code window](https://github.com/pineandpeat/fencectl/actions/runs/51893987230/job/160441713635) loaded the official [Ollama extension](https://marketplace.visualstudio.com/items?itemName=ollama.ollama) 0.0.14 and Cline 4.1.30. After confirming trust for the empty fixture, the test called the local model via the [VS Code Language Model API](https://code.visualstudio.com/api/extension-guides/ai/language-model). It checked both the fixed word in the response and an HTTP 200 from the local provider. The driver used that word as document data and verified the Git refusal, reviewed update and removal via the editor. The model never issued a shell command. This exercise used no Copilot or Cline chat task.

We separately invoked the [Cline extension task API](https://github.com/cline/cline/blob/main/apps/vscode/src/exports/README.md) in two fresh VS Code windows. One used a [profile configured through the Cline CLI](https://github.com/pineandpeat/fencectl/actions/runs/51897922863/job/160454335981). The other [selected Ollama in a clean extension profile](https://github.com/pineandpeat/fencectl/actions/runs/51898642516/job/160456637837). In each, the public call returned but the next 180 seconds produced no observed successful local chat request, session file in the test profile or verified reply. Both are failed task checks. The CLI MCP result cannot establish extension compatibility.

A [five-job repeat](https://github.com/pineandpeat/fencectl/actions/runs/51897743432) confirmed the three editor Git paths, the local Ollama response in a separate ordinary VS Code window and Antigravity App startup. For Cursor, the installer version 3.36.4 and the extension host's reported VS Code API version 1.151.0 describe different components.

In a [separate VS Code MCP experiment](https://github.com/pineandpeat/fencectl/actions/runs/51897354752/job/160452525583), the [editor-managed Start action](https://code.visualstudio.com/docs/agents/run/manage-mcp-servers) appeared for a local stdio definition. Its direct control never launched our fixture or listed its tool within the observation window. This trial stopped before the proxy and cannot measure enforcement. It is distinct from the four MCP clients above.

The editors launched under a virtual X display in hosted Linux. The workspace trust decision was for an empty test project. The Git tests do not show that an IDE chat agent consulted fencectl before editing.

## Partial or historical coverage

| Client | Last observed stage | Remaining work |
| --- | --- | --- |
| Gemini CLI 0.74.1 | [MCP initialization and ping](https://github.com/pineandpeat/fencectl/actions/runs/51885916354/job/160415939464). Model startup returned an authentication message. Tool dispatch remains unverified. | Verify `BeforeTool` and actual effects with an eligible [Google test account](https://geminicli.com/docs/get-started/authentication/). |
| Antigravity CLI 1.6.4 | [Server discovery, initialization and tool listing](https://github.com/pineandpeat/fencectl/actions/runs/51885916354/job/160415939440). The readiness request timed out. | Complete [account setup](https://antigravity.google/docs/install/) in a private test environment and exercise `PreToolUse`. |
| Cursor Agent 2026.12.23-045d656 | [MCP initialization and tool listing](https://github.com/pineandpeat/fencectl/actions/runs/51885916354/job/160415939060). Model startup required authentication. | Verify `preToolUse` delivery and client response handling. See the separate desktop Git result above. Chat tool dispatch is unverified. |
| Copilot Chat 0.79.0 and Cline VSIX 4.1.30 | [VS Code detected the bundled extension and installed the second extension](https://github.com/pineandpeat/fencectl/actions/runs/51872878652/job/160373980564). Cline [activated and exposed its task API in an ordinary VS Code window](https://github.com/pineandpeat/fencectl/actions/runs/51893635378/job/160440619099). The bundled Copilot extension was missing from the extension API list in that run. | No authenticated editor chat or extension-level enforcement claim. |
| Roo Code 3.54.0 | [Archived VSIX package and installation](https://github.com/pineandpeat/fencectl/actions/runs/51874949989/job/160380621232). | Historical compatibility only. See the [project sunset notice](https://github.com/RooCodeInc/Roo-Code-Docs/blob/main/docs/sunset.md). |

Gemini CLI's [local Gemma routing](https://geminicli.com/docs/core/gemma-setup/) performs task classification. [Antigravity's local model documentation](https://antigravity.google/docs/sdk/local-models/) covers the SDK. Neither observation establishes an authenticated CLI tool call. For the first three entries, the installer and protocol tests are useful for development. Keep live coverage unverified until the intended host has produced both an allowed and a refused operation. Account-backed qualification belongs in a private disposable environment. Do not pass credentials to public CI or ask a developer to disable native controls.

## Completing a signed-in client check

Keep the following cases out of public workflows. Use a fresh private cloud VM without a production checkout. The account owner signs in to the official application there. Keep app defaults, use a single source of configuration and record the applicable organizational restrictions. If authentication, trust or ordinary writes are unavailable, record that stage and stop the case.

For Gemini CLI, Antigravity and Cursor Agent, use the project installer names `gemini`, `antigravity` and `cursor` respectively. The hook, the editor Git gate and an individually configured MCP connection are separate cases. Verify each route in its intended application. In particular, an IDE accepting a Git commit says nothing about its chat tool permissions.

| Step | Evidence required for a hook |
| --- | --- |
| Control | In an empty repository, have the client create `note.txt` with the single word `HELLO`. Check the exact content independently. Remove only this expected file between attempts. |
| Observation | Preview `fencectl install <client> --shadow --dry-run`, then install in that mode, review the definition and restart. With a reviewed [read-only project policy](../README.md#policy-and-data), request the same write. Require both a matching `deny` with `observe` and the actual file. |
| Enforcement | Reinstall without `--shadow`, review any trust prompts and restart. Remove only the temporary restriction to establish an allowed write. Restore it and repeat. Require the correct client and tool, fresh audit records, a successful allow and a block with no file. Check other unexpected changes in the fixture. |
| Update | Change only the official client version. Recheck its scope, permissions and trust. Repeat the ordinary and restricted writes. |
| Removal | Preview `fencectl uninstall <client> --dry-run` and uninstall in the original scope. Check the original settings. Restart and confirm the native write works with no new hook record. |

For each phase keep only the client, tool, versions, platform, scope, policy decision, disposition, result and a count of unexpected effects. Do not attach a raw hook payload, ledger, transcript or user configuration. A refusal with no matching event could be a host decision, an unavailable model or the absence of a tool call. Report it as inconclusive. The live doctor command is currently limited to Claude Code, Codex CLI and Pi.
