# fencectl documentation

[English](../README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

## Start with a task

| I want to… | Start here | What to look for |
| --- | --- | --- |
| Install or upgrade | [Download checks](GUIDE.md#verify-a-download) · [Migration notes](../CHANGELOG.md#upgrading-to-v140) | The CLI on the client's PATH matches the intended version |
| See a decision safely | [Two commands](../README.md#try-a-decision) | One allow, one deny, no commands executed |
| Connect one agent | [Setup and removal](GUIDE.md#start-with-a-disposable-project) | The client calls the hook and honors the response |
| Diagnose a silent hook | [Troubleshooting](GUIDE.md#when-the-result-is-unexpected) | Scope, mode, trust, tool and process restart |
| Review without changing files | [Example policies](../examples/README.md) · [Read-only session](GUIDE.md#verify-a-read-only-session) | A permitted read and a role-based refusal on a development build |
| Check a commit or pull request | [Git hook](GUIDE.md#git-and-mcp) · [GitHub Action](CI.md) | The staged snapshot or the intended pair of revisions |
| Inspect an MCP connection | [Server configuration](GUIDE.md#route-one-mcp-connection) | What the wrapped server received |
| Review a proposed edit | [One-file review](GUIDE.md#review-one-replacement) | The preview, terminal decision and resulting file in development builds |
| Interpret prior decisions | [Audit and replay](GUIDE.md#policy-and-data) | Stored fields, privacy limits and incomplete histories |

## Evaluate a claim

- [Release checks](TESTING.md#what-shipped-in-v140) distinguish the tag build, client behavior and fresh installations from public channels.
- [Go command reference](https://pkg.go.dev/github.com/pineandpeat/fencectl/cmd/fencectl) shows the version indexed by Go and its introductory examples.
- [Client evidence](CLIENT_SUPPORT.md) lists tested operations, host versions, operating systems and outstanding account checks.
- [Threat model](THREAT_MODEL.md) explains what the client and operating system must enforce.
- [Test results](TESTING.md) distinguish coverage, executable tests and live sessions. [Evaluation notes](SECURITY_EVAL.md) record controls, failed attempts and retests.
- [Requirements](SECURITY_REQUIREMENTS.md) map each control to a failure condition. The [pilot guide](PILOT.md) covers an independent setup and a voluntary seven-day trial.

## Work on the project

Use the [source map](ARCHITECTURE.md) to trace an event. Then read the [contribution guide](../CONTRIBUTING.md), [code of conduct](../CODE_OF_CONDUCT.md) and [roadmap](../ROADMAP.md). Report sensitive behavior through the [private security channel](../SECURITY.md).
