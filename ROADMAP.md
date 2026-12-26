# Roadmap

## First users

A team already using more than one coding client needs to know which actions were checked in a particular session. The first workflow is a read-only review in a disposable repository followed by a reviewed change and a Git gate. The operator should be able to reproduce a denial, inspect its reason and remove the integration without losing existing settings.

## Before another release

- Keep the same effective policy across supported entry points. Cover upgrades from published configurations, concurrent edits, interrupted replacement and rollback. Track which cases preserve exact bytes and which preserve settings only.
- Re-run a real allowed operation, a refused operation and a rollback on the candidate binary. Record the client version, operating system, server or tool, evidence of trust and whether the command actually reached the guard. Review the [support table](docs/CLIENT_SUPPORT.md).
- Verify the settings of a signed-in test account on a private disposable machine for integrations that require vendor authentication. Keep account credentials and interactive pairing outside public CI. Leave unsupported combinations unclaimed.
- Review the privacy of audit, session state, diagnostic exports and opt-in replay. Recheck that a lost audit write is visible.
- Ask an independent maintainer to reproduce the documented workflow and review migration risks. Keep release credentials outside client test jobs. Run the release checks against the exact artifact before publishing.

## Product validation

Recruit developers using at least two clients. Observe setup without coaching, time to a first verified decision, normal tasks interrupted, useful incremental interventions, successful removal and voluntary continued use. Ask for sanitized counts and reasons. Keep command history local by default. Compare the same tasks with native client permissions and other tools. Revisit the value of each check when the native host already handles it.

Hold new adapters and defenses until existing integrations meet their stated scope. Retire instructions for discontinued products. New claims need an implementation owner, a runnable test and evidence from the relevant host. Use the [requirements map](docs/SECURITY_REQUIREMENTS.md) for review.
