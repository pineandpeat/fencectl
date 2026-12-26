# Security policy

Report a suspected security issue through [GitHub private reporting](https://github.com/pineandpeat/fencectl/security/advisories) if available or contact the maintainer at `pineandpeat.oss@gmail.com`. Avoid public disclosure of sensitive details while a report is being assessed.

Include the fencectl build and installation source, the client and OS version, the exact integration being tested, whether the hook was trusted, the expected outcome and the observed side effect. Prefer a disposable project and synthetic markers. Remove credentials, personal paths, account IDs, transcripts and repository contents before sharing. Do not attach raw ledgers or state files.

If a protection appears inactive, pause affected unattended work. Inspect the actual client configuration and rollback path in a trusted environment. Review retained logs privately for unexpected sensitive content. Following an actual disclosure, follow your organization's incident and credential-rotation procedures.

Read the [threat model](docs/THREAT_MODEL.md) and [client evidence](docs/CLIENT_SUPPORT.md) for scope. Security fixes on an unreleased branch are absent from published artifacts until a release includes them.
