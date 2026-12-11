# Terragrunt Plan Summary

[![CI](https://github.com/leohori/terragrunt-plan-summary/actions/workflows/ci.yml/badge.svg)](https://github.com/leohori/terragrunt-plan-summary/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/leohori/terragrunt-plan-summary)](https://github.com/leohori/terragrunt-plan-summary/releases)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Terragrunt%20Plan%20Summary-blue?logo=github)](https://github.com/marketplace/actions/terragrunt-plan-summary)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/leohori/terragrunt-plan-summary/badge)](https://scorecard.dev/viewer/?uri=github.com/leohori/terragrunt-plan-summary)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

A GitHub Action that turns a `terragrunt run --all plan` into one pull request comment: a table of the units with changes, a warning when something is destroyed or replaced, and the resource and output changes of each unit. Imports, moves and `removed` blocks count as changes too. The comment is updated on every push instead of piling up.

<img src="docs/comment.png" alt="Pull request comment with a table of Terragrunt units and their planned changes, a destroy warning, and the resource list of one unit" width="720">

It reads the JSON plans that Terragrunt writes with `--json-out-dir`, so it does not depend on parsing log output. It has no runtime dependencies.

## Usage

```yaml
permissions:
  contents: read
  pull-requests: write

steps:
  - uses: actions/checkout@v7

  # ... set up Terraform, Terragrunt and cloud credentials ...

  - name: Plan
    working-directory: live/dev
    run: terragrunt run --all --non-interactive plan --json-out-dir "$RUNNER_TEMP/plans"

  - uses: leohori/terragrunt-plan-summary@v0
    with:
      plan-dir: ${{ runner.temp }}/plans
```

On older Terragrunt versions (for example 0.67), use `terragrunt run-all plan --terragrunt-json-out-dir <dir>`.

### Several stacks in one PR

Give each stack its own `header`, so each one keeps its own comment:

```yaml
  - uses: leohori/terragrunt-plan-summary@v0
    with:
      plan-dir: ${{ runner.temp }}/plans-prod
      header: prod
      title: Terragrunt plan (prod)
```

### Block a merge on destroys

Set `fail-on-destroy`. The comment is still posted, then the step fails. To let a reviewed destroy through with a label, add `labeled` and `unlabeled` to the trigger so adding the label re-runs the check:

```yaml
on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled]

# ...

  - uses: leohori/terragrunt-plan-summary@v0
    with:
      plan-dir: ${{ runner.temp }}/plans
      fail-on-destroy: ${{ !contains(github.event.pull_request.labels.*.name, 'allow-destroy') }}
```

## Inputs

| Name | Default | Description |
| --- | --- | --- |
| `plan-dir` | required | Directory passed to `--json-out-dir`. Each plan file below it is one unit. |
| `plan-file-name` | `tfplan.json` | Name of the JSON plan files. |
| `title` | `Terragrunt plan` | Heading of the comment. |
| `header` | `''` | Keeps a separate comment per stack. |
| `comment` | `true` | With `false`, only the job summary is written. |
| `fail-on-destroy` | `false` | Fail the step when a unit destroys or replaces a resource. Outputs and the comment are still written. |
| `comment-author` | `github-actions[bot]` | Login that owns the comment. Only its comments are updated; set it when `github-token` is a PAT or an App token. |
| `github-token` | `github.token` | Needs `pull-requests: write`. |

## Outputs

| Name | Description |
| --- | --- |
| `has-changes` | `true` when at least one unit has resource or output changes. |
| `has-destroys` | `true` when at least one unit destroys or replaces a resource. |
| `changed-units` | JSON array of the units with changes. |

The summary is also written to the job summary, including on `push` events where there is no PR to comment on. A comment is capped at 65,536 characters, so a very large plan is truncated in the comment but kept whole in the job summary.

`@v0` follows the latest `v0.x.y` release. Pin a commit SHA if you prefer.

## Development

```bash
npm test
```

The fixtures in `test/fixtures/stack` come from a real `terragrunt run --all plan --json-out-dir` over `terraform_data` resources, trimmed to the fields the action reads.

## License

MIT
