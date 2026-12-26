# Contributing to fencectl

Read our [code of conduct](CODE_OF_CONDUCT.md). Use a fresh test repository and synthetic data. Report sensitive issues privately through the [security policy](SECURITY.md). For ordinary bugs include the host and version, whether a hook was delivered and the observed effect. A false positive on a routine task is especially useful.

## Find the right place

| Change | Start here | What to include |
| --- | --- | --- |
| A setup failure | [Installation report](https://github.com/pineandpeat/fencectl/issues/new?template=bug_report.yml) | CLI and host versions, scope and first failing step |
| A normal operation was blocked | [False positive report](https://github.com/pineandpeat/fencectl/issues/new?template=false_positive.yml) | A synthetic example, rule ID and expected result |
| An agent wrote something it should not have | [Private report](https://github.com/pineandpeat/fencectl/security/advisories/new) | A minimal reproduction without credentials, personal paths or logs |
| A change to the CLI or an adapter | [Source map](docs/ARCHITECTURE.md) | The entry point, affected clients and a control case |
| An example or translation | [Documentation index](docs/README.md) | Matching commands, outcomes and limits in all three introductions |

## Review checklist

- Start with a failing case on the previous build. Keep the comparison input unchanged. Add a clean control and state what would count as an inconclusive result.
- For an adapter, update the protocol parser, response format, configuration locations, installer, detector and scanner together where relevant. Check a real tool in the actual host before extending the [support table](docs/CLIENT_SUPPORT.md).
- For a persistent edit, check preview, conflicting settings, reinstallation, interruption, backup and uninstall. Preserve unrelated user settings and modes.
- For any change touching logs, check all default outputs and storage warnings with an opaque synthetic marker. An opt-in replay command may retain private data.
- Keep the [threat model](docs/THREAT_MODEL.md), CLI help, translations and integration examples consistent. Use immutable Action revisions and read-only workflow permissions where possible.

## Development checks

Use Go 1.26, Git and Python 3.11 or newer in a disposable environment. Run the executable contract checks with the binary you just built.

```sh
go vet ./...
go test -count=1 ./...
go test -race -count=1 ./...
go build -o bin/fencectl ./cmd/fencectl
bin/fencectl eval
bin/fencectl policy test --config examples/readonly.yaml examples/readonly.tests.yaml
python3 -I tools/lab/check_sources.py bin/fencectl
python3 tools/lab/contracts.py bin/fencectl
```

The [coverage checks and recovery tests](docs/TESTING.md) give the exact commands, minimum counts and client-testing limits. Attach a failing control and its corrected result to a bug fix. Keep private projects and credentials out of test logs.

CI also uses Node.js to syntax-check the editor and SDK drivers. It checks local links in the operator documentation and exercises the quick start in a fresh profile before running the archive rehearsal.

## Packaging and release checks

Continuous integration uses a disposable version string to exercise the same five archives as the tag workflow. [The archive script](tools/build-archives.sh) requires a fresh output directory, a version such as `0.0.0-lab.1`, Bash, Go, zip, unzip, tar, cmp and GNU sha256sum. No publishing credentials are needed to check the files.

For a stable release, run the Release workflow manually on the reviewed commit with a tag such as `v1.4.0`. A rehearsal has read-only repository access and creates no tag or release. Check CI, native tests and real client sessions before pushing the tag. A tag push repeats those checks on the actual archives. Only a separate job can attest the bytes and create a draft. Inspect the draft, verify the six files, add migration notes and publish it. Never move a tag or replace a published archive. Update the tap from the published checksums and confirm installation from the public channels.

Use the [distribution workflow](.github/workflows/distribution.yml) with the same tag and `channel: draft` before publishing. GitHub restricts access to unpublished releases. Only the draft job in that workflow has write access to repository contents. It checks metadata, provenance and checksums without checking out source or running the downloaded programs. After publication, run `channel: public` to download and execute the released archives, install both pinned and latest Go versions and test the tap on macOS and Linux. To check the tap separately on Apple silicon with macOS 26, select `channel: homebrew-macos-26`. Confirm the release selected by [Marketplace](https://github.com/marketplace/actions/fencectl-ai-agent-security-gate) separately.

Keep the version in the changelog, three introductions and [verification guide](docs/GUIDE.md) aligned. Pin the Action examples and [consumer](.github/workflows/consumer.yml) to the released commit. Run the consumer workflow manually to exercise that public revision. A push only tests the checkout.

The client labs install external packages, launch real applications and may download large public models. Use the manual workflows in a reviewed branch, with fresh hosted runners and no personal accounts, secrets or production datasets. See [evaluation guidance](docs/SECURITY_EVAL.md).
