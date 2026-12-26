# GitHub Actions

[Marketplace](https://github.com/marketplace/actions/fencectl-ai-agent-security-gate) · [Action inputs and outputs](../action.yml) · [Consumer tests](../.github/workflows/consumer.yml)

## Pull request check

Save the following workflow in your repository under `.github/workflows/fencectl.yml`. It needs the base commit and HEAD. Use full history when the depth of the comparison is unknown. The job only needs read access to the repository.

This example pins the Action to the full commit ID of [v1.4.0](https://github.com/pineandpeat/fencectl/tree/v1.4.0). Review the revision before upgrading. The Action builds from its own source and uses Python 3 to combine SARIF runs.

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
        with:
          fetch-depth: 0
          persist-credentials: false
      - id: guard
        uses: pineandpeat/fencectl@8c875bc51c9b39cd633e30a09ebb107f66060d2a
        with:
          mode: both
          base-ref: ${{ github.event.pull_request.base.sha }}
          sarif-file: fencectl.sarif
```

`both` requires a comparison base by default. The Action tries the PR base or the previous push SHA if the input is empty. Only `both` with `fail-on-missing-base: false` may skip a missing base. Explicitly invalid, unavailable and identical bases fail. `diff-gate` always requires a base. For an intentional scan alone select `scan`. Inspect `scan-status` and `diff-gate-status` alongside the step outcome. A status of `ran` says the check completed, including runs that found a problem.

## Choosing a mode

| Mode | Repository scan | Diff | If no base can be resolved |
| --- | --- | --- | --- |
| `scan` | Yes | No | A base is unnecessary |
| `diff-gate` | No | Yes | Fails |
| `both` (default) | Yes | Yes | Fails by default |

To run on an initial push with no predecessor, use `mode: scan`. Avoid supplying an external PR title, branch description or arbitrary shell expression as a revision.

## Results

The example writes `fencectl.sarif` into the workspace. It does not upload the report. Check the step outcome and both outputs, `steps.guard.outputs.scan-status` and `steps.guard.outputs.diff-gate-status`. A findings report can exist after the step failed. A value of `skipped` is not evidence of a clean result. An invalid input can fail the step before any output exists.

[See the v1.4.0 consumer run](https://github.com/pineandpeat/fencectl/actions/runs/51926207973/job/160544676365). The [consumer workflow](../.github/workflows/consumer.yml) creates a fresh Git repository, exercises the local Action and a pinned public revision, and checks the resulting SARIF. The [threat model](THREAT_MODEL.md) describes what a repository-level check can and cannot see.
