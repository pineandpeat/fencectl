# Security policy

## Report a problem privately

Report a suspected security issue through [GitHub private reporting](https://github.com/pineandpeat/fencectl/security/advisories/new) or contact the maintainer at `pineandpeat.oss@gmail.com`. Avoid public disclosure of sensitive details while a report is being assessed.

Include the fencectl build and installation source, the client and OS version, the exact integration being tested, whether the hook was trusted, the expected outcome and the observed side effect. Prefer a disposable project and synthetic markers. Remove credentials, personal paths, account IDs, transcripts and repository contents before sharing. Do not attach raw ledgers or state files.

## If a check seems inactive

If a protection appears inactive, pause affected unattended work. Inspect the actual client configuration and rollback path in a trusted environment. Review retained logs privately for unexpected sensitive content. Following an actual disclosure, follow your organization's incident and credential-rotation procedures.

## Verify the build and scope

Use the [release list](https://github.com/pineandpeat/fencectl/releases) and [archive verification instructions](docs/GUIDE.md#verify-a-download) to identify the bytes you installed. Include the result of `fencectl version` in a report. A GitHub build attestation covers a release asset. A local `fencectl attest` snapshot covers audit records. Each has its own verification procedure.

Read the [threat model](docs/THREAT_MODEL.md) and [client evidence](docs/CLIENT_SUPPORT.md) for scope. Security fixes on an unreleased branch are absent from published artifacts until a release includes them.
