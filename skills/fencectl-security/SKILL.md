---
name: fencectl-security
description: >-
  Inspect selected repository settings, review coding-agent hook status, and
  check a staged change with fencectl. Use when the user wants a local policy
  or integration check. Separate static configuration from observed behavior.
---

# Check an agent integration with fencectl

Match the commands to the installed release. Run `fencectl version` and `fencectl help` first. Older versions may have different flags, scopes and audit behavior.

## Inspect without changing settings

1. Use `fencectl scan --json .` in the intended project and report the selected, inspected and skipped counts. If the target is untrusted, use an isolated environment. Do not execute project setup code to complete a scan.
2. Check `fencectl doctor --json` for a detected program, matching configuration, scope and remaining trust requirements. `doctor --deep` inspects selected user settings. Only inspect those settings if that is part of the task.
3. Use `fencectl policy validate` to check the effective policy. Treat explicitly selected configuration files as trusted input.
4. Use `fencectl check --json 'git status'` for a command decision without running it. `fencectl diff-gate --staged` checks pending changes. Use `fencectl lock --verify --staged` when the project maintains a reviewed configuration lock. Report an invalid base or incomplete scan as incomplete.

## If installation or verification is requested

- Start with a disposable project, an explicit client and a preview such as `fencectl install codex --shadow --dry-run`. Apply only the requested scope. Shadow mode lets actions proceed. Do not use global settings as a default.
- Review the exact installed command with the client. Codex requires review via `/hooks`. Leave trust and permission decisions to the operator. Recheck after changing a command or upgrading the client.
- `doctor --verify` checks protocol examples inside the binary. For a real check on a supported enforcing configuration, use `doctor --live claude`, `doctor --live codex` or `doctor --live pi` at the same project root. Ask for the specified two separate tool calls in one session. Record the observed files and paired events. Never report static configuration, a simulated input or a historical event as current protection.
- Remove a managed integration with `fencectl uninstall <client> --dry-run` and the matching uninstall command in the original scope. Preserve existing user settings. For a manual MCP wrapper, restore the operator's original server entry.
- Keep real credentials out of tests, transcripts and examples. Read `fencectl audit` and `fencectl verify` for decision metadata and local ledger consistency. Report storage warnings. Command retention is optional and carries privacy risk.

## Report limits

Name the executable version, operating system, host, exact tool or proxied server, policy, observed effect and gaps. Windows Job Objects provide process controls only. Local roles classify known actions. Installed hooks depend on delivery by the host. The bundled `eval` corpus measures its own examples. Consult [client evidence](../../docs/CLIENT_SUPPORT.md) and the [threat model](../../docs/THREAT_MODEL.md) for scope.
