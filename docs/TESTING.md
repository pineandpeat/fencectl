# What we tested

Use this page to choose the test that answers your question. The [client matrix](CLIENT_SUPPORT.md) describes which actions reached an adapter. The [threat model](THREAT_MODEL.md) lists assumptions, including local write access and missing events. Hosted client jobs use disposable repositories and public fixtures. Each linked run identifies its commit. A passing result applies to the tested build and operation.

## Coverage on five native runners

The [Linux baseline](https://github.com/pineandpeat/fencectl/actions/runs/51900968485/job/160464098849) covered 5,060 of 7,192 statements (70.36%). The table uses the [later five-runner qualification](https://github.com/pineandpeat/fencectl/actions/runs/51914534184). Each job built the executable, ran vet, measured all Go packages without cached test results and ran 58 CLI checks in temporary directories. Different backends compile different files.

| Build target | Covered | Total | Missed | Statements |
| --- | ---: | ---: | ---: | ---: |
| [Linux x64](https://github.com/pineandpeat/fencectl/actions/runs/51914534184/job/160507238554) | 7,238 | 7,604 | 366 | 95.19% |
| [Linux ARM64](https://github.com/pineandpeat/fencectl/actions/runs/51914534184/job/160507238573) | 7,238 | 7,604 | 366 | 95.19% |
| [macOS Apple silicon](https://github.com/pineandpeat/fencectl/actions/runs/51914534184/job/160507238256) | 7,207 | 7,526 | 319 | 95.76% |
| [macOS Intel](https://github.com/pineandpeat/fencectl/actions/runs/51914534184/job/160507238617) | 7,207 | 7,526 | 319 | 95.76% |
| [Windows x64](https://github.com/pineandpeat/fencectl/actions/runs/51914534184/job/160507238532) | 7,202 | 7,547 | 345 | 95.43% |

The [coverage workflow](../.github/workflows/coverage.yml) measures Linux on pull requests, relevant pushes to main and manual runs. The [acceptance workflow](../.github/workflows/acceptance.yml) checks each native target separately. The minimum is 94% of all Go statements before rounding, with [separate package floors](../tools/lab/coverage.py). A failing check exits nonzero. Repository rules determine whether merging requires a green check.

The [separate Linux process measurement](https://github.com/pineandpeat/fencectl/actions/runs/51914505024/job/160507144073) ran an instrumented executable through the CLI fixtures and public corpus. Those commands exercised 4,853 of 7,604 statements (63.82%). Combining identical source spans with the Go tests reached 7,239 statements (95.20%). The additional statement was the CLI entry point. Only the Go test profile counts toward the 94% minimum.

Coverage records execution. A test can execute code without checking the right effect. Linux gaps include 71 sandbox statements, 54 CLI statements and 40 policy statements. Some are resource failures during file replacement, unsupported OS calls or interrupted setup. Use the per-file counts to choose a failure case and verify that the original file, exit code and audit records are correct. Go coverage excludes the Python drivers, shell scripts and client applications.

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
| Does a real client obey the decision? | [Linux client sessions](https://github.com/pineandpeat/fencectl/actions/runs/51905858985) and [matching file requests through three clients](CLIENT_SUPPORT.md#same-changes-through-three-different-clients) compare native controls, decisions, files and removal. They use local models. |
| Can a different host reproduce it? | [Windows and macOS sessions](https://github.com/pineandpeat/fencectl/actions/runs/51908029210) have separate jobs. The Windows Claude control failed in the first run. A [fresh isolated repeat](https://github.com/pineandpeat/fencectl/actions/runs/51908696369/job/160488700667) passed. |
| What happens in T3 Code? | The [Codex provider](https://github.com/pineandpeat/fencectl/actions/runs/51905858978/job/160479674704) and [Pi provider](https://github.com/pineandpeat/fencectl/actions/runs/51905858978/job/160479675019) used separate test profiles. A new provider needs its own check. |
| Does a denied call reach the MCP server? | The [OpenCode](https://github.com/pineandpeat/fencectl/actions/runs/51908136459/job/160486923445), [Copilot CLI](https://github.com/pineandpeat/fencectl/actions/runs/51908136459/job/160486923479) and [Grok](https://github.com/pineandpeat/fencectl/actions/runs/51910015214/job/160492894664) checks use an instrumented local server. A [Grok timeout](https://github.com/pineandpeat/fencectl/actions/runs/51908136459/job/160486923221) before guard delivery supplied no enforcement evidence. |
| Does the editor check a Git commit? | [Desktop checks](https://github.com/pineandpeat/fencectl/actions/runs/51914534585) cover VS Code Git, Cursor Git, a local VS Code model and Antigravity startup separately. Editor chat needs separate authorization. |
| Does a scan identify the correct staged line? | [A failed hunk test](https://github.com/pineandpeat/fencectl/actions/runs/51913664743/job/160504494125) and [a failed URI test](https://github.com/pineandpeat/fencectl/actions/runs/51914378913/job/160506745476) led to [checks with a real Git index](../tools/lab/contracts.py). The [independent consumers](https://github.com/pineandpeat/fencectl/actions/runs/51914534282) check an immutable Action revision and a separate checkout. They verify clean and flagged results, privacy, locations, invalid inputs and the SARIF schema. |
| Are recovery and OS controls exercised? | [Process, Git, storage, race and parser checks](https://github.com/pineandpeat/fencectl/actions/runs/51913280348) and [Mac controls](https://github.com/pineandpeat/fencectl/actions/runs/51913280378) exercise specific behaviors. [Package tests](https://github.com/pineandpeat/fencectl/actions/runs/51913280320) run five archive builds. |
| Does it remain usable over time? | The [one-hour exercise](https://github.com/pineandpeat/fencectl/actions/runs/51905858923/job/160479674787) checked 360 cycles of real CLI, Git and monitoring effects. The [20,000-entry comparison](https://github.com/pineandpeat/fencectl/actions/runs/51913379314/job/160503585556) used synthetic events to isolate ledger processing. |

The [bundled suite](https://github.com/pineandpeat/fencectl/actions/runs/51913280348/job/160503268750) matched 249 labeled risk cases and 96 benign controls. It is a public regression set maintained by the project. It cannot measure field detection, false alarms in a new repository, resistance to arbitrary instructions or the market value of the product.

## Still open

[Signed-in client tests](https://github.com/pineandpeat/fencectl/issues/12), [an independent install](https://github.com/pineandpeat/fencectl/issues/13) and [a seven-day, two-client pilot](https://github.com/pineandpeat/fencectl/issues/14) require separate evidence. Follow the [pilot checklist](PILOT.md) and keep raw traces private. A missing login, missing event, timeout or native refusal is inconclusive for guard enforcement.
