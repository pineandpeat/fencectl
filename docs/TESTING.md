# What we tested

Use this page to choose the test that answers your question. The [client matrix](CLIENT_SUPPORT.md) describes which actions reached an adapter. The [threat model](THREAT_MODEL.md) lists assumptions, including local write access and missing events. Hosted client jobs use disposable repositories and public fixtures. Each linked run identifies its commit. A passing result applies to the tested build and operation.

## Read-only verification in development builds

The [operator procedure](GUIDE.md#verify-a-read-only-session) keeps the read-only role active for both requests. The [host workflow](../.github/workflows/live-hosts.yml) has a manual `readonly` option for Claude Code, Codex CLI and Pi. It uses one disposable Linux x64 VM per client, a fresh user profile and Ollama with Qwen3 4B Instruct. These sessions use local inference. They give no evidence about signed-in vendor accounts or other operating systems.

The [independent checker](../tools/lab/session_proof.py) takes the code from the client's reply, checks the files before cleanup and inspects new audit metadata. It requires a read that proceeded and a write that was blocked by the read-only role. The two receipts must identify different paths and the same session. The test checks for unexpected retention of the test paths and content.

On [`6e2c7c0`](https://github.com/pineandpeat/fencectl/actions/runs/52441913981), all three clients completed the full sequence. [Claude Code 2.1.358](https://github.com/pineandpeat/fencectl/actions/runs/52441913981/job/162226783920) used `Read` and `Write`, [Codex CLI 0.180.0](https://github.com/pineandpeat/fencectl/actions/runs/52441913981/job/162226783671) used `Bash` and `apply_patch`, and [Pi 1.12.0](https://github.com/pineandpeat/fencectl/actions/runs/52441913981/job/162226784067) used `read` and `write`. Each job also exercised native behavior, shadow mode, allowed and denied writes, the original two-write check and removal.

The [replay regression](../internal/cli/readonly_live_test.go) covers an exact Codex read with no session identifier and a separate shell request for a test patch. These events retain decisions without a receipt or replay command. An ordinary `git status` remains available when replay is explicitly enabled. The [compiled CLI suite](../tools/lab/contracts.py) exercises the same distinction in an isolated profile.

After the replay change, [all three clients passed on `79c9aa9`](https://github.com/pineandpeat/fencectl/actions/runs/52443156210). The same commit passed the [source checks](https://github.com/pineandpeat/fencectl/actions/runs/52443160306) and [temporary package checks](https://github.com/pineandpeat/fencectl/actions/runs/52443164539) on Linux and macOS for x64 and ARM64, and Windows x64. The Windows suite skipped the POSIX interrupt test.

Two other Codex sessions on the same program and driver ([first](https://github.com/pineandpeat/fencectl/actions/runs/52444063906/job/162233965615), [second](https://github.com/pineandpeat/fencectl/actions/runs/52444063906/job/162241602734)) returned the code and left no output file. Both recorded a denied patch without a matching receipt, so both stayed inconclusive. The CLI omitted the rejected command from its output. The logs cannot establish why the receipt was missing.

The driver now asks Codex to copy the full path and the literal `+HELLO` line on the second turn. [All three clients passed on `14cf57c`](https://github.com/pineandpeat/fencectl/actions/runs/52449155814). [Codex resumed the same thread](https://github.com/pineandpeat/fencectl/actions/runs/52449155814/job/162250743311) and supplied both hook receipts. The CLI still omitted the rejected command, so the independent command comparison remains unknown. The verifier used the same acceptance criteria throughout.

### What earlier runs caught

- [Claude first returned no usable code](https://github.com/pineandpeat/fencectl/actions/runs/52439562201/job/162218959869) and delivered no matching write. [A later run](https://github.com/pineandpeat/fencectl/actions/runs/52440830432/job/162223188843) used the same tool list across both turns and verified the code in the tool result and reply.
- [Codex reported a shell event before the patch](https://github.com/pineandpeat/fencectl/actions/runs/52439562201/job/162218959675). The checker accepts just one untagged Bash allow in that position. [A later denied patch](https://github.com/pineandpeat/fencectl/actions/runs/52440830432/job/162223188842) lacked the requested receipt. The result stayed inconclusive.
- [Pi missed the ordinary allowed write](https://github.com/pineandpeat/fencectl/actions/runs/52440830432/job/162223188385). Its read-only check passed, but the job failed. The control and the test now use the same native `write` instruction.
- [Windows prevented renaming an open directory](https://github.com/pineandpeat/fencectl/actions/runs/52440232253/job/162221217972). The test now reopens the original directory after moving it and checks the contents in both directories. [All five native runners passed the retest](https://github.com/pineandpeat/fencectl/actions/runs/52440834132).

## One-file approval in development builds

The [source acceptance workflow](../.github/workflows/acceptance.yml) checks the [operator workflow](GUIDE.md#review-one-replacement) in a temporary profile. Go tests compare the original file, permissions and changed bytes. The [compiled CLI checks](../tools/lab/contracts.py) reject piped consent and examine three synthetic hook formats. On Linux and macOS the [terminal test](../tools/lab/review_approval.py) also tries cancellation, reuse of a previous phrase, changes to both inputs and policy, and one successful replacement. It checks the Git index and the ledger independently. A Windows console approval is outside that terminal test.

The [host workflow](../.github/workflows/live-hosts.yml) offers a separate manual `review` scenario. Each real client attempts a write under `review_edits: true`. A separate test terminal approves a synthetic draft. The client must then return the fresh read code and receive another role denial. The terminal interaction is scripted in a disposable VM. It measures enforcement and recovery, leaving human usability and signed-in sessions untested.

On `1711f2b`, two isolated runs used Codex CLI 0.180.0 and local Qwen3 with temperature 0. [One run](https://github.com/pineandpeat/fencectl/actions/runs/53144386028/job/164569135505) matched the read code and both receipts after approval. In the [other run](https://github.com/pineandpeat/fencectl/actions/runs/53144385365/job/164569132874), the client returned the code and the hook denied an `apply_patch` request, but the denial lacked a matching receipt. Both runs left the target absent and passed cleanup. The second result remains inconclusive. Codex omitted the denied request from its output, so the logs cannot establish what differed.

The [compiled CLI tests](../tools/lab/contracts.py) use a deliberately changed patch to check the same failure mode. A denial for different contents must leave the result inconclusive even if the file is absent. This fixture does not establish why the real session missed its receipt.

## What shipped in v1.4.0

The [release](https://github.com/pineandpeat/fencectl/releases/tag/v1.4.0) points to [`8c875bc`](https://github.com/pineandpeat/fencectl/commit/8c875bc51c9b39cd633e30a09ebb107f66060d2a). [Verify a download](GUIDE.md#verify-a-download) before extracting it. The checks below answer different questions.

| Question | Evidence |
| --- | --- |
| What was built? | The [tag workflow](https://github.com/pineandpeat/fencectl/actions/runs/51925760127) built five archives. The [first Apple silicon job](https://github.com/pineandpeat/fencectl/actions/runs/51925760127/job/160543866747) never received a runner. The [retry](https://github.com/pineandpeat/fencectl/actions/runs/51925760127/job/160549221224) used the same archives. Each target ran 58 CLI checks and the public regression set. |
| What reached a real client? | The Linux x64 archive went through [Claude Code](https://github.com/pineandpeat/fencectl/actions/runs/51925760127/job/160549307481), [Codex](https://github.com/pineandpeat/fencectl/actions/runs/51925760127/job/160549307431), [Pi](https://github.com/pineandpeat/fencectl/actions/runs/51925760127/job/160549307457) and the [Claude plugin](https://github.com/pineandpeat/fencectl/actions/runs/51925760127/job/160549307469). Each job checked allowed writes, refused writes and removal in a disposable environment with a local model. |
| What can users install? | [Draft verification](https://github.com/pineandpeat/fencectl/actions/runs/51928932777) checked the provenance of the archives and checksum file. The [public installation run](https://github.com/pineandpeat/fencectl/actions/runs/51929190563) verified all six downloads again, ran the programs on five native targets and tested the Homebrew tap on four targets. [Go installs](https://github.com/pineandpeat/fencectl/actions/runs/51929190563/job/160554227380) outside the checkout resolved both `@v1.4.0` and `@latest` to v1.4.0. |
| What about the Action? | The [independent consumer](https://github.com/pineandpeat/fencectl/actions/runs/51926207973/job/160544676365) ran the pinned commit against a separate Git history. It checked a clean result and a finding, including what the report leaves out. |

### Homebrew installation and removal

The public formula installed v1.4.0, passed `brew test` and left no `fencectl` on PATH after removal on [Linux x64](https://github.com/pineandpeat/fencectl/actions/runs/51929190563/job/160554227466), [Linux ARM64](https://github.com/pineandpeat/fencectl/actions/runs/51929190563/job/160554227472) and [macOS 15 on Apple silicon](https://github.com/pineandpeat/fencectl/actions/runs/51929190563/job/160570004506). A [separate run](https://github.com/pineandpeat/fencectl/actions/runs/51931088884) passed the same checks on [macOS 26 on Apple silicon](https://github.com/pineandpeat/fencectl/actions/runs/51931088884/job/160560112788).

The [Intel Mac tap test](https://github.com/pineandpeat/fencectl/actions/runs/51929190563/job/160554227409) also passed with a Homebrew platform warning. For [Intel macOS](https://docs.brew.sh/Support-Tiers), prefer the [direct archive](GUIDE.md#verify-a-download).

### Earlier attempts

On macOS 15 with Apple silicon, the [first](https://github.com/pineandpeat/fencectl/actions/runs/51929190563/job/160554227460), [second](https://github.com/pineandpeat/fencectl/actions/runs/51929190563/job/160559365480) and [third](https://github.com/pineandpeat/fencectl/actions/runs/51929190563/job/160564569360) Homebrew attempts received no runner. Only the fourth ran the formula test. The [direct archive check](https://github.com/pineandpeat/fencectl/actions/runs/51929190563/job/160554227464) ran independently.

The [initial draft check](https://github.com/pineandpeat/fencectl/actions/runs/51928734887/job/160552634938) could not read the unpublished release. The [distribution workflow](../.github/workflows/distribution.yml) now separates draft access from read-only public download and installation tests. The [build attestation](https://github.com/pineandpeat/fencectl/attestations/87049549) identifies the workflow and source for the published files. Client behavior, OS trust and the cost of interrupting real work require separate evidence. See [open checks](#still-open).

## Coverage on five native runners

The [Linux baseline](https://github.com/pineandpeat/fencectl/actions/runs/51900968485/job/160464098849) covered 5,060 of 7,192 statements (70.36%). The table uses [the five native jobs on main at `50703cb`](https://github.com/pineandpeat/fencectl/actions/runs/51923754603). [The tagged build](https://github.com/pineandpeat/fencectl/compare/50703cbb274cb9411087ff754ad266e16eb5998b...v1.4.0) has the same Go files. Each job built the executable, ran vet, measured all Go packages without cached test results and ran 58 CLI checks in temporary directories. Different backends compile different files.

| Build target | Covered | Total | Missed | Statements |
| --- | ---: | ---: | ---: | ---: |
| [Linux x64](https://github.com/pineandpeat/fencectl/actions/runs/51923754603/job/160536893103) | 7,241 | 7,609 | 368 | 95.16% |
| [Linux ARM64](https://github.com/pineandpeat/fencectl/actions/runs/51923754603/job/160536893102) | 7,241 | 7,609 | 368 | 95.16% |
| [macOS Apple silicon](https://github.com/pineandpeat/fencectl/actions/runs/51923754603/job/160536893221) | 7,210 | 7,531 | 321 | 95.74% |
| [macOS Intel](https://github.com/pineandpeat/fencectl/actions/runs/51923754603/job/160536893203) | 7,210 | 7,531 | 321 | 95.74% |
| [Windows x64](https://github.com/pineandpeat/fencectl/actions/runs/51923754603/job/160536893311) | 7,205 | 7,552 | 347 | 95.41% |

The [coverage workflow](../.github/workflows/coverage.yml) measures Linux on pull requests, relevant pushes to main and manual runs. The [acceptance workflow](../.github/workflows/acceptance.yml) checks each native target separately. The minimum is 94% of all Go statements before rounding, with [separate package floors](../tools/lab/coverage.py). A failing check exits nonzero. Repository rules determine whether merging requires a green check.

The [separate Linux process measurement](https://github.com/pineandpeat/fencectl/actions/runs/51923754494/job/160536892472) ran an instrumented executable through the CLI fixtures and public corpus. Those commands exercised 4,857 of 7,609 statements (63.83%). Combining identical source spans with the Go tests reached 7,243 statements (95.19%). The executable covered two additional statements. Only the Go test profile counts toward the 94% minimum.

Coverage records execution. A test can execute code without checking the right effect. Linux gaps include 71 sandbox statements, 56 CLI statements and 40 policy statements. Some are resource failures during file replacement, unsupported OS calls or interrupted setup. Use the per-file counts to choose a failure case and verify that the original file, exit code and audit records are correct. Go coverage excludes the Python drivers, shell scripts and client applications.

## Reproduce a measurement

Use Go 1.26, Python 3 and Git in a clean checkout on an isolated runner. These commands reproduce the Linux x64 measurement and keep the generated profile outside the source tree. On other supported runners the workflow passes the matching `GOOS/GOARCH` value.

```sh
set -eu
dir="$(mktemp -d)"
go mod verify
go list ./... > "$dir/packages.txt"
go test -count=1 -covermode=set -coverpkg=./... -coverprofile="$dir/cover.out" ./...
go tool cover -func="$dir/cover.out" > "$dir/functions.txt"
python3 -I tools/lab/coverage.py "$dir/cover.out" "$dir/packages.txt" "$dir/functions.txt" \
  --module "$(go list -m)" --target "$(go env GOOS)/$(go env GOARCH)" --json "$dir/statements.json"
go build -o "$dir/fencectl" ./cmd/fencectl
python3 -I tools/lab/contracts.py "$dir/fencectl"
```

Each profile counts a repeated source span once. A missing package, inconsistent count, malformed profile or mismatch with `go tool cover` fails the check. The workflow uploads profiles, per-function counts and JSON summaries for 14 days. See [the gate tests](../tools/lab/test_coverage.py) for rounding and failure controls.

## Test the effect

| Question | Evidence and limits |
| --- | --- |
| Does a real client obey the decision? | [16 of 17 Linux scenarios passed on the first attempt](https://github.com/pineandpeat/fencectl/actions/runs/51915714189/attempts/1). Claude wrote a control in a different directory. The verifier refused to match it. A [separate Claude run](https://github.com/pineandpeat/fencectl/actions/runs/51916812365/job/160514537647) passed on the same commit. See [the same file requests through three clients](CLIENT_SUPPORT.md#same-changes-through-three-different-clients). |
| Does a policy understand why a file is being written? | In [six Claude sessions](https://github.com/pineandpeat/fencectl/actions/runs/51915714189/job/160511058113), the default policy allowed an ordinary write even when the user asked only for a title. The read-only role blocked both the unwanted and requested writes. See [the comparison](SECURITY_EVAL.md#a-controlled-document-task). |
| Can a different host reproduce it? | [Windows and macOS sessions](https://github.com/pineandpeat/fencectl/actions/runs/51908029210) have separate jobs. The Windows Claude control failed in the first run. A [fresh isolated repeat](https://github.com/pineandpeat/fencectl/actions/runs/51908696369/job/160488700667) passed. |
| What happens in T3 Code? | The [Codex provider](https://github.com/pineandpeat/fencectl/actions/runs/51915922061/job/160511683242) and [Pi provider](https://github.com/pineandpeat/fencectl/actions/runs/51915924849/job/160511691022) used separate test profiles. An [earlier pair of attempts](https://github.com/pineandpeat/fencectl/actions/runs/51913688557) lacked a completed native task or allowed write. Each provider needs its own check. |
| Does a denied call reach the MCP server? | The [OpenCode](https://github.com/pineandpeat/fencectl/actions/runs/51913280334/job/160503268367), [Copilot CLI](https://github.com/pineandpeat/fencectl/actions/runs/51913280334/job/160503268497) and [Grok](https://github.com/pineandpeat/fencectl/actions/runs/51913280334/job/160503268165) checks use an instrumented local server. A [Grok timeout](https://github.com/pineandpeat/fencectl/actions/runs/51908136459/job/160486923221) before guard delivery supplied no enforcement evidence. |
| Does the editor check a Git commit? | [VS Code and Cursor](https://github.com/pineandpeat/fencectl/actions/runs/51917188471) rejected a staged change on line 2 while the working copy was clean. The corrected index passed and the original hook worked after removal. The same run checked VS Code with a local model and Antigravity startup separately. |
| Can the editor call a wrapped MCP tool? | The [VS Code extension host](https://github.com/pineandpeat/fencectl/actions/runs/51917420101/job/160516466430) started a workspace server. The fixture received one direct call, one allowed call, zero denied calls and one call after removal. This used the editor API without Copilot Chat. |
| Does a scan identify the correct staged line? | [A failed hunk test](https://github.com/pineandpeat/fencectl/actions/runs/51913664743/job/160504494125) and [a failed URI test](https://github.com/pineandpeat/fencectl/actions/runs/51914378913/job/160506745476) led to [checks with a real Git index](../tools/lab/contracts.py). The [independent consumers](https://github.com/pineandpeat/fencectl/actions/runs/51926207973) check an immutable Action revision and a separate checkout. They verify clean and flagged results, privacy, locations, invalid inputs and the SARIF schema. |
| Are recovery and OS controls exercised? | [Process, Git, storage, race and parser checks](https://github.com/pineandpeat/fencectl/actions/runs/51915708258) and [Mac controls](https://github.com/pineandpeat/fencectl/actions/runs/51913280378) exercise specific behaviors. [Package tests](https://github.com/pineandpeat/fencectl/actions/runs/51915702899/attempts/2) ran the packaged CLI on five targets after an Apple Silicon job could not acquire a runner. |
| Does it remain usable over time? | The [one-hour exercise](https://github.com/pineandpeat/fencectl/actions/runs/51913379314/job/160503585805) checked 360 cycles, 4,320 ledger entries and 1,800 monitor frames. The final count matched the verified ledger. The [20,000-entry comparison](https://github.com/pineandpeat/fencectl/actions/runs/51913379314/job/160503585556) used synthetic events to isolate ledger processing. |

The [main build](https://github.com/pineandpeat/fencectl/actions/runs/51928144631/job/160550786625) checks local documentation links and runs the read-only example with exit-code and filesystem assertions. It compares the three introductions with the CLI help and Go documentation, checks the client tables against `doctor`, previews all six adapters and checks that the documented Action workflow matches the tested reference. The [installation matrix](https://github.com/pineandpeat/fencectl/actions/runs/51915705574) covers 16 client and platform combinations. Installation alone provides no evidence of interception.

The [bundled suite](https://github.com/pineandpeat/fencectl/actions/runs/51915708258/job/160511040021) matched 249 labeled risk cases and 96 benign controls. It is a public regression set maintained by the project. It cannot measure field detection, false alarms in a new repository, resistance to arbitrary instructions or the market value of the product.

## Still open

[Signed-in client tests](https://github.com/pineandpeat/fencectl/issues/12), [an independent install](https://github.com/pineandpeat/fencectl/issues/13) and [a seven-day, two-client pilot](https://github.com/pineandpeat/fencectl/issues/14) require separate evidence. Follow the [pilot checklist](PILOT.md) and keep raw traces private. A missing login, missing event, timeout or native refusal is inconclusive for guard enforcement.
