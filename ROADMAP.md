# Roadmap

[Public board](https://github.com/users/pineandpeat/projects/6) · [Current milestone](https://github.com/pineandpeat/fencectl/milestone/17) · [Release history](https://github.com/pineandpeat/fencectl/milestones?state=closed)

[v1.4.0](https://github.com/pineandpeat/fencectl/releases/tag/v1.4.0) shipped on 26 December 2026. See [release and installation checks](docs/TESTING.md#what-shipped-in-v140). The [five native coverage checks](https://github.com/pineandpeat/fencectl/actions/runs/51923754603) and the [client table and installation checks](https://github.com/pineandpeat/fencectl/actions/runs/51928144631/job/160550786625) were complete. Signed-in sessions, an independent install and the seven-day trial remain open. The board and linked issues track later changes.

| Evidence | What counts |
| --- | --- |
| [Coverage and missing paths](https://github.com/pineandpeat/fencectl/issues/11) | Reproducible counts and a failing threshold on a clean runner |
| [Client scope](https://github.com/pineandpeat/fencectl/issues/15) | Each supported route has a defined boundary, a test and a rollback procedure |
| [Signed-in clients](https://github.com/pineandpeat/fencectl/issues/12) | A private cloud session with a native control, an allowed task, a denial and a rollback |
| [Independent reproduction](https://github.com/pineandpeat/fencectl/issues/13) | A separate maintainer reproduces the workflow without coaching |
| [Two-client pilot](https://github.com/pineandpeat/fencectl/issues/14) | Seven days of voluntary use with interruption and removal results |

## Next development priority

Make one read-only review easy to start, verify and leave. The [document experiment](docs/SECURITY_EVAL.md#a-controlled-document-task) showed that an ordinary write can be unrelated to the user's request. A stricter role also stopped a write the user explicitly wanted.

1. Show the active role, scope and trust state before a review. Tell the operator which client and tool have actually been tested.
2. Make a transition to editing an explicit operator choice. Show the settings that would change, preserve stricter user policy and keep a reversible path back to review.
3. Compare the same task with native permissions alone. Measure unexpected writes stopped, requested work interrupted and successful recovery. Do not count a missing tool invocation as a successful block.

These are proposed changes. Today's workflow uses [explicit project policy](examples/README.md) and [host verification](docs/GUIDE.md#start-with-a-disposable-project).

## First users

A team already using more than one coding client needs to know which actions were checked in a particular session. The first workflow is a read-only review in a disposable repository followed by a reviewed change and a Git gate. The operator should be able to reproduce a denial, inspect its reason and remove the integration without losing existing settings.

## Release checks and outstanding client evidence

- Keep the same effective policy across supported entry points. Cover upgrades from published configurations, concurrent edits, interrupted replacement and rollback. Track which cases preserve exact bytes and which preserve settings only.
- Re-run a real allowed operation, a refused operation and a rollback on the candidate binary. Record the client version, operating system, server or tool, evidence of trust and whether the command actually reached the guard. Review the [support table](docs/CLIENT_SUPPORT.md).
- Verify the settings of a signed-in test account on a private disposable machine for integrations that require vendor authentication. Keep account credentials and interactive pairing outside public CI. Leave unsupported combinations unclaimed.
- Review the privacy of audit, session state, diagnostic exports and opt-in replay. Recheck that a lost audit write is visible.
- Ask an independent maintainer to reproduce the documented workflow and review migration risks. Keep release credentials outside client test jobs. Run the release checks against the exact artifact before publishing.

## Product validation

Use the [pilot procedure and recording sheet](docs/PILOT.md) with developers using at least two clients. Observe setup without coaching, time to a first verified decision, normal tasks interrupted, useful incremental interventions, successful removal and voluntary continued use. Ask for sanitized counts and reasons. Keep command history local by default. Compare the same tasks with native client permissions and other tools. Revisit the value of each check when the native host already handles it.

Hold new adapters and defenses until existing integrations meet their stated scope. Retire instructions for discontinued products. New claims need an implementation owner, a runnable test and evidence from the relevant host. Use the [requirements map](docs/SECURITY_REQUIREMENTS.md) for review.
