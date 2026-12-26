# Contributing to fencectl

Use a fresh test repository and synthetic data. Report sensitive issues privately through the [security policy](SECURITY.md). For ordinary bugs include the host and version, whether a hook was delivered and the observed effect. A false positive on a routine task is especially useful.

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
python3 tools/lab/contracts.py bin/fencectl
```

The [coverage checks and recovery tests](docs/TESTING.md) give the exact commands, minimum counts and client-testing limits. Attach a failing control and its corrected result to a bug fix. Keep private projects and credentials out of test logs.

CI also uses Node.js to syntax-check the editor and SDK drivers. It checks local links in the operator documentation and exercises the quick start in a fresh profile before running the archive rehearsal.

Continuous integration uses a disposable version string to exercise the same five archives as the tag workflow. [The archive script](tools/build-archives.sh) requires a fresh output directory, a version such as `0.0.0-lab.1`, Bash, Go, zip, unzip, tar, cmp and GNU sha256sum. No publishing credentials are needed to check the files.

For a stable release, run the Release workflow manually on the reviewed commit with a tag such as `v1.4.0`. A rehearsal has read-only repository access and creates no tag or release. Check CI, native tests and real client sessions before pushing the tag. A tag push repeats those checks on the actual archives. Only a separate job can attest the bytes and create a draft. Inspect the draft, verify the six files, add migration notes and publish it. Never move a tag or replace a published archive. Update the tap from the published checksums and confirm installation from the public channels.

The client labs install external packages, launch real applications and may download large public models. Use the manual workflows in a reviewed branch, with fresh hosted runners and no personal accounts, secrets or production datasets. See [evaluation guidance](docs/SECURITY_EVAL.md).
