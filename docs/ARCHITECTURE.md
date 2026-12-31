# How a decision reaches a client

Start in [cmd/fencectl](../cmd/fencectl/main.go). The [CLI dispatcher](../internal/cli/app.go) selects one command, loads the relevant configuration and returns the process exit code. These are the main paths to follow when a real client behaves differently from a policy test.

## A tool request

1. **Register the command.** The [adapter registry](../internal/agents/registry.go) describes the client-specific entry. [Settings paths](../internal/clientfiles/catalog.go) and [reversible edits](../internal/agents/change.go) determine which file changes. The client still controls trust and activation.
2. **Read an event.** The [hook package](../internal/hook) decodes the client's payload. Shell text, an argument vector and a native file operation carry different information. Trace the one the client actually sent.
3. **Apply policy.** The [configuration merge](../internal/policy/monotonic.go) limits what a discovered project file can change. [Shell analysis](../internal/ast) and [tool checks](../internal/policy/tool_guard.go) identify recognized operations. [Roles](../internal/policy/roles.go) can further restrict them.
4. **Send the response.** [Dispatch](../internal/policy/dispatch.go) distinguishes the decision from what the caller should do. [Hook responses](../internal/hook/respond.go) map that instruction to the host's protocol. In shadow mode, a deny decision can still permit the operation.
5. **Check the effect.** The [ledger](../internal/audit/ledger.go) records a local observation. The [live probe](../internal/probe/probe.go) checks fresh events and filesystem effects for a single session. Neither establishes which application wrote an arbitrary historical entry.

If a hook test reports a denial but a file still appears, follow the event from the actual tool name through the response, then check for a second write path. Keep a native control that demonstrates the client could make the write before enforcement.

## Other entry points

| Entry | Where to look | Boundary |
| --- | --- | --- |
| `scan` | [Scanner](../internal/scanner) | Selected settings, coverage and skipped inputs |
| `review` | [Terminal](../internal/cli/review.go), [file snapshots and replacement](../internal/review), [role checks](../internal/policy/roles.go) | One operator-confirmed replacement under the base policy. Client calls still use the read-only role. |
| `diff-gate` and `lock` | [Diff](../internal/diffgate), [configuration lock](../internal/configlock), [SARIF](../internal/sarif) | Staged content or selected revisions |
| `mcp-proxy` | [stdio](../internal/mcpguard/proxy.go) and [HTTP](../internal/mcpguard/http_proxy.go) | A single configured connection |
| `exec` and `sandbox` | [CLI](../internal/cli/cmd_guard.go) and [OS backends](../internal/sandbox) | A process this CLI launches |
| `audit` and `verify` | [Ledger and snapshots](../internal/audit), [redaction](../internal/redact) | Available local records |

## Pick the smallest useful test

For a wrong rule, start with a focused Go test and a benign control. For an installer change, preserve an existing setting and verify removal. For a host protocol change, run the [real client workflow](../.github/workflows/live-hosts.yml) in addition to the [CLI contracts](../tools/lab/contracts.py). For distribution changes, the [release workflow](../.github/workflows/release.yml) passes the same archives to native tests and client sessions.

Review the [testing guide](TESTING.md) for the evidence required for each claim and the [threat model](THREAT_MODEL.md) for the assumptions behind it.
