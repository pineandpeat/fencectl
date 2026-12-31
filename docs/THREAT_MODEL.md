# What fencectl can enforce

Consider a developer who opens a project, asks a coding agent to make a change and then reviews a commit. A project file, an MCP response or a generated script can influence what the model tries to do. The goal is to check selected actions at a boundary the developer controls, minimize records of sensitive inputs, and make missing coverage visible.

## What must be trusted

- The installed executable, its directory, the client process, the account running both, and the host's configuration and approval mechanism. Use a controlled PATH. A project able to replace the invoked binary can control the decision.
- The user policy and any explicitly selected policy file. Keep trusted files and the audit directory outside repositories writable by untrusted code. The project may add restrictions. Review its rules before accepting them.
- The operating system, user session and any administrator controlling them. Use a separate account, sandbox or disposable VM for unknown code. A process with the same privileges as the user may be able to change local records or configuration.
- The initial baseline when approving configuration or tool definitions. A digest records a particular observation. Review the material before accepting it and keep an independent copy.

## Where each check runs

| Stage | Evidence to examine | Remaining risk |
| --- | --- | --- |
| Before opening a repository | Selected files, skipped files and findings from `scan --json` | File selection, size bounds, generated content and syntax limit what is inspected. A clean scan cannot establish project safety. |
| Before a tool call | Client review status, actual hook delivery, decision, and a separate check of the effect | The host decides which tools to expose and when to invoke hooks. Missing events, unsupported argument forms and allowed programs' internal operations are outside this check. |
| Across calls | State under `~/.fencectl/state.json`, populated when a session ID is available | Identity comes from the caller. Fresh IDs, sessions from different providers and expired state limit correlation. State can retain local session IDs. |
| At command launch | Parsed command, role, decision, approval path and child exit status | A role restricts recognized tool and command patterns. It cannot follow arbitrary program behavior. A stopped client or missing executable may have host-dependent consequences. |
| At an MCP connection | Named server, observed schema, actual calls forwarded, and returned metadata | Only traffic routed through that proxy is visible. Initial trust, opaque tool names, dynamic responses, resource access and alternate transports require separate assessment. |
| At commit | Git index, staged lock and staged diff | A local pre-commit runs only when invoked. A reviewer must approve lockfile updates, including changes to both content and lock in a single commit. |
| In CI | Checkout depth, resolved base, step outcome, status outputs and SARIF categories | An incorrect workflow, a missing required check or an unreviewed change to CI can defeat the intended process. Protect the merge policy independently. |

## Project policy and host configuration

A user policy at `~/.fencectl/policy.yaml` is the primary constraint. In its absence, automatic discovery starts with the built-in limits. Project restrictions are added at startup from the current working directory. A user-selected `--config` file is trusted when no user policy exists. File discovery does not walk arbitrary parent directories. The operator can select a directory for the deep and protocol checks with `--dir`. Run the two-turn check from the actual project root. Starting a tool in a subdirectory or a relocated profile may select different settings.

Use `--shadow` only for observation. In particular, changing an agent installation to shadow leaves an existing Git hook untouched. Observe-only hook behavior does not apply to `exec`, `sandbox` or `mcp-proxy`. The local command launcher requires interactive confirmation for review decisions, otherwise it refuses. A confirmation response can be sent to Claude. Other unattended hook paths and MCP calls refuse confirmation-required actions. A host can still refuse an allowed request.

During installation fencectl validates planned edits, preserves unrelated JSON settings, checks for edits before replacement and attempts rollback on ordinary errors. It rewrites JSON formatting. The Git integration keeps a separate pre-commit backup when chaining an existing hook. It refuses a custom hooks path and shared worktree layouts. This mechanism cannot guarantee atomicity across several files during power loss, kernel failure or hostile concurrent edits. Back up settings and inspect the preview before switching scope.

## Operator-reviewed replacement

The [single-file review](GUIDE.md#review-one-replacement) separates the agent's read-only decisions from a local operator action. `review_edits` adds a restriction at either policy scope. The underlying role, workspace and protected paths still apply. A shadow policy and disabled read-only role rules are incompatible with the setting. Explicitly installed shadow hooks remain observational. Neither the CLI nor a successful session check mediates all commands, alternate working directories, unregistered tools or other processes.

Trust the local user, project root, policy and audit locations, and the terminal used for confirmation. A fresh phrase protects against accidental input, pipes and replay. A program controlling the terminal or the same account can still act as the operator. The preview can contain sensitive information that a detector misses. Shell history, terminal recording, draft files and client transcripts are outside the ledger's privacy controls.

The operator command compares file identity, bytes, timestamps, modes, parent directories and effective policy. It stages a private temporary file in the destination directory and serializes replacements using the same local ledger lock. Checks cannot exclude a hostile concurrent change between the last comparison and the rename. Replacement creates a new file with the prior permission bits. Do not rely on preservation of ACLs, ownership, extended attributes or alternate streams. A crash, power loss or storage failure can leave a temporary file or a missing result record. Keep a separate backup and inspect the worktree before recovery.

## Platform controls

| Backend | Boundary exercised | What to check before relying on it |
| --- | --- | --- |
| macOS Seatbelt | Selected private reads and protected or out-of-workspace writes, plus network profile rules | Operating system support, profile contents and actual file effects. With `--no-net` local connections can remain available. Add `--no-localhost` for the stricter profile. |
| Linux bubblewrap | Namespace and mount setup, selected masked paths and network namespace when requested | Availability of bubblewrap and user namespaces on the actual host. The example network test uses a local listener. |
| Linux Landlock fallback | Selected path and write restrictions when supported by the kernel | No parity claim for protected subpaths or networking. Requesting `--no-net` requires bubblewrap and fails without it. |
| Windows Job Object | Active process count and process cleanup on job handle closure | Assignment happens after process creation. Processes running before assignment, callers outside the job and OS-specific behavior can limit coverage. Files and network remain accessible. `--no-net` is rejected. |

The sandbox applies to the launched process tree. An installed client hook does not automatically place the client's tools in it. Proxy destination rules depend on routing. In particular, a proxy-aware client and a direct network connection are different controls. Do not use a host allowlist alone as proof of complete network isolation. Avoid passing production credentials to untrusted programs, even with the optional broker enabled. A process with access to an authorized service can still request actions there.

## What a record proves

A decision is one of `allow`, `confirm` or `deny`. Its disposition is `proceed`, `ask`, `block` or `observe`. The final effect belongs to the executor. Inspect the independent file, index, process or server state. The receipt in `doctor --live` correlates a fresh test directory, effective policy, executable, project and the session ID supplied by the client. The two path bindings are different. The session label changes with the test. The check compares the configuration at both endpoints and requires a verified ledger prefix and new records. It cannot detect all transient changes, authenticate the host or prove that the same policy will apply in a later session.

The [read-only check](GUIDE.md#verify-a-read-only-session) requires a fresh value returned by the client, the same control file at the end, and a role denial for an ordinary write. The operator creates a temporary file through the verifier. No client operation receives an exemption. A local process with access to the fixture can read the code. The client and model may retain it in their history. Keep the project disposable. An absent target at the end cannot rule out a transient file or establish anything about other paths.

The default audit minimizes inputs. Redacted command retention is opt-in. Unknown formats can survive a redactor. Old logs and exported snapshots may still contain sensitive material. Other channels include command history, user-chosen rule IDs, filenames, client transcripts, crash reports and CI artifacts. Treat them as private. An audit write failure warns and retains the current decision. A corrupt state store blocks stateful actions until reviewed. Local hash verification detects inconsistencies within the supplied history. External evidence is needed to establish completeness or protect against local replacement.

See [security requirements](SECURITY_REQUIREMENTS.md), [client coverage](CLIENT_SUPPORT.md), [lab methodology](SECURITY_EVAL.md) and [private reporting](../SECURITY.md).
