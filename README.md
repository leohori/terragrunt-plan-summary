# Terragrunt Plan Summary

[![CI](https://github.com/leohori/terragrunt-plan-summary/actions/workflows/ci.yml/badge.svg)](https://github.com/leohori/terragrunt-plan-summary/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/leohori/terragrunt-plan-summary)](https://github.com/leohori/terragrunt-plan-summary/releases)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Terragrunt%20Plan%20Summary-blue?logo=github)](https://github.com/marketplace/actions/terragrunt-plan-summary)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/leohori/terragrunt-plan-summary/badge)](https://scorecard.dev/viewer/?uri=github.com/leohori/terragrunt-plan-summary)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

A GitHub Action that turns a `terragrunt run --all plan` into one pull request comment: a table of the units with changes, a warning when something is destroyed or replaced (naming the resources you marked as protected), and the resource and output changes of each unit, with the reason for every replace and destroy (the attribute that forces a replacement, a taint, a `-replace`, a removed resource block…). Imports, moves and `removed` blocks count as changes too. It also flags security-sensitive AWS changes, such as ingress opened to the internet or an IAM wildcard. The comment is updated on every push instead of piling up.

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

### Protect stateful resources

List the resources that must not be destroyed by accident in `protected-resources`: patterns on the resource type, the address or, for a moved resource, the previous address, where `*` matches any characters. Separate them with newlines, commas or spaces; a `#` at the start of an item comments out the rest of the line. A destroy or replace of one of them is listed by name in the comment's warning and in the `protected-destroys` output. With `fail-on-destroy: protected`, only those fail the step, so ordinary replacements still merge:

```yaml
  - uses: leohori/terragrunt-plan-summary@v0
    with:
      plan-dir: ${{ runner.temp }}/plans
      fail-on-destroy: protected
      protected-resources: |
        aws-stateful
        module.network.aws_vpc.*
        aws_iam_role.github_*
```

The `aws-stateful` preset covers resources that hold data, logs or keys: RDS, Aurora, DocumentDB, Neptune, Redshift, DynamoDB, Aurora DSQL, Keyspaces, Timestream, ElastiCache, MemoryDB, OpenSearch, S3 (including directory and table buckets), EFS, FSx, EBS volumes, Backup vaults, CloudWatch log groups, KMS keys, Secrets Manager secrets, MSK, Kinesis, SQS, Amazon MQ, ECR, Cognito user pools and Route 53 zones. See [`src/protect.js`](src/protect.js) for the exact list.

### Why a resource is replaced

A replacement in a plan usually raises the same question: what forces it? The comment answers it next to each replace and destroy, from the plan's `replace_paths` and `action_reason`:

```diff
-/+ aws_db_instance.main  (forced by availability_zone, engine)
-/+ aws_instance.web  (tainted)
-/+ aws_lambda_function.api  (requested with -replace)
-   aws_s3_bucket.old  (removed from the configuration)
-   aws_subnet.private[2]  (count index out of range)
```

A taint, a `-replace` or a `replace_triggered_by` is named as the cause even when Terraform also lists attributes. Paths show attribute names and list indices only: map keys and set elements can hold values, so they appear as `[…]`, as in `tags[…]`, and long paths are shortened.

### Security-sensitive changes

The action reads the before and after values of each AWS resource in the plan and flags changes that add risk. Only risk introduced by the plan is reported, so a security group that was already open is not reported on every pull request. Findings never include attribute values from the plan.

| Category | Flagged when the plan… |
| --- | --- |
| Network exposure | Opens ingress to `0.0.0.0/0` or `::/0` (security groups, including the default one, and their rules), makes an RDS instance publicly accessible, or opens the EKS API endpoint to the internet |
| IAM | Allows all actions (`*`) or all IAM actions (`iam:*`), or uses `Allow` with `NotAction`, in a policy, role inline policy or SSO permission set; or attaches `AdministratorAccess` to a principal that didn't have it |
| Data exposure | Allows any principal (or uses `NotPrincipal`) without a positive condition that limits the caller (such as `aws:PrincipalOrgID` or `aws:SourceArn`; `Not*` and `IfExists` operators don't count), in an IAM trust policy or the resource policy of an S3 bucket or access point, SQS queue, SNS topic, KMS key, ECR repository, Secrets Manager secret, EFS file system, Backup vault or OpenSearch domain; lets any principal invoke a Lambda function; turns off or removes an S3 public access block; or makes a bucket ACL public |
| Encryption | Creates an unencrypted RDS instance or Aurora cluster, EBS volume, or instance or launch template block device; turns off EBS encryption by default or KMS key rotation; deletes or replaces a KMS key; or removes a bucket's encryption configuration |
| Logging | Turns off or deletes CloudTrail, GuardDuty or AWS Config recording, or deletes a VPC flow log |

Changes are judged in the context of the whole plan: narrowing or merging open rules, moving a rule or an `AdministratorAccess` attachment to another resource, rewriting a policy without changing what it allows, or deleting a bucket or VPC together with its children is not reported. A value known only after apply, such as ports or EKS CIDRs, is reported as such rather than guessed.

To fail the check on findings, set `fail-on-security-findings: true`. To turn the checks off, set `security-checks: false`. The rules complement a static scanner such as checkov or tfsec, which reads the code, by reporting what the plan is about to change.

### Units whose plan failed

A unit that fails to plan leaves no plan file, and the units that depend on it are skipped, so their changes are silently missing from the summary. Pass Terragrunt's run report (`--report-file`, Terragrunt 0.81.2 or later; add `--experiment report` on versions where it is still an experiment) and the comment lists, at the top, every unit whose plan failed and every unit skipped because a dependency failed. The step then fails, after the comment is posted; set `fail-on-failed-units: false` to only report them. Let the plan step continue on error so the summary still runs:

```yaml
  - name: Plan
    id: plan
    continue-on-error: true
    working-directory: live/dev
    run: >-
      terragrunt run --all --non-interactive
      --report-file "$RUNNER_TEMP/report.json"
      plan --json-out-dir "$RUNNER_TEMP/plans"

  - uses: leohori/terragrunt-plan-summary@v0
    with:
      plan-dir: ${{ runner.temp }}/plans
      report-file: ${{ runner.temp }}/report.json
```

Run the plan from the directory whose units the plans cover, so the report and `plan-dir` name units the same way. Error messages stay in the job log: they can quote variable values, so the comment never shows them.

## Inputs

| Name | Default | Description |
| --- | --- | --- |
| `plan-dir` | required | Directory passed to `--json-out-dir`. Each plan file below it is one unit. |
| `plan-file-name` | `tfplan.json` | Name of the JSON plan files. |
| `title` | `Terragrunt plan` | Heading of the comment. |
| `header` | `''` | Keeps a separate comment per stack. |
| `comment` | `true` | With `false`, only the job summary is written. |
| `fail-on-destroy` | `false` | `true` fails the step when a unit destroys or replaces a resource, `protected` only when one of `protected-resources` is destroyed or replaced. Outputs and the comment are still written. |
| `protected-resources` | `''` | Patterns on the resource type, address or previous address (`*` matches any characters), or the `aws-stateful` preset. Their destroys and replacements are named in the comment. |
| `report-file` | `''` | Terragrunt run report (`--report-file`, JSON or CSV). Units whose plan failed or was skipped are listed in the comment. |
| `fail-on-failed-units` | `true` | Fail the step when the report lists a failed or skipped unit, or when `report-file` is set but missing. Outputs and the comment are still written. |
| `security-checks` | `true` | Flag security-sensitive AWS changes. |
| `fail-on-security-findings` | `false` | Fail the step when the plan has security findings. Outputs and the comment are still written. |
| `comment-author` | `github-actions[bot]` | Login that owns the comment. Only its comments are updated; set it when `github-token` is a PAT or an App token. |
| `github-token` | `github.token` | Needs `pull-requests: write`. |

## Outputs

| Name | Description |
| --- | --- |
| `has-changes` | `true` when at least one unit has resource or output changes. |
| `has-destroys` | `true` when at least one unit destroys or replaces a resource. |
| `changed-units` | JSON array of the units with changes. |
| `protected-destroys` | JSON array of the protected resources destroyed or replaced, each with `unit`, `address`, `action` and, when the plan gives them, Terraform's `reason` (its `action_reason`) and the `forced_by` attributes that force a replacement. |
| `has-failures` | `true` when the run report lists a failed or skipped unit, or is missing. |
| `failed-units` | JSON array of the failed or skipped units, each with `unit`, `result` (`failed` or `early exit`) and, for a skipped unit, the `dependency` directory that failed; `ref` is set for runs over git refs. |
| `has-security-findings` | `true` when the plan has at least one security-sensitive change. |
| `security-findings` | JSON array of findings, each with `unit`, `address`, `category` and `message`. |

The summary is also written to the job summary, including on `push` events where there is no PR to comment on. A comment is capped at 65,536 characters, so a very large plan is truncated in the comment but kept whole in the job summary.

`@v0` follows the latest `v0.x.y` release. Pin a commit SHA if you prefer.

## Development

```bash
npm test
```

The fixtures in `test/fixtures/stack` come from a real `terragrunt run --all plan --json-out-dir` over `terraform_data` resources, trimmed to the fields the action reads.

## License

MIT
