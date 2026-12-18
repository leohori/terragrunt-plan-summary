# Changelog

All notable changes to this action. Versions follow [Semantic Versioning](https://semver.org/); the `v0` tag always points to the latest `v0.x.y` release.

## [Unreleased]

## [0.7.0] - 2026-12-18

### Added

- Each replace and destroy shows why: the attributes that force a replacement (`replace_paths`), or a taint, a `-replace`, `replace_triggered_by`, a removed resource block, a count index or `for_each` key that went away. It appears in the unit's resource list and in the protected destroy warning, and the `protected-destroys` output gets the optional `reason` and `forced_by` fields. Paths show attribute names and list indices only; map keys and set elements, which can hold values, appear as `[…]`. Lines for replaced and destroyed resources now end with the reason in parentheses. ([#15](https://github.com/leohori/terragrunt-plan-summary/pull/15))

## [0.6.0] - 2026-12-16

### Added

- `report-file` input: reads Terragrunt's run report (`--report-file`, JSON or CSV) and lists, at the top of the comment, the units whose plan failed or was skipped because a dependency failed, so missing changes no longer pass as "no changes". New input `fail-on-failed-units` (default `true`) and outputs `has-failures` and `failed-units`. ([#13](https://github.com/leohori/terragrunt-plan-summary/pull/13))

### Fixed

- A malformed plan file no longer quotes its contents in the error, and the error annotation is escaped so a unit name cannot start another workflow command. ([#13](https://github.com/leohori/terragrunt-plan-summary/pull/13))

## [0.5.0] - 2026-12-16

### Added

- `protected-resources` input: patterns on the resource type, address or previous address (`*` matches any characters), or the `aws-stateful` preset. Their destroys and replacements are named in the comment and in the new `protected-destroys` output, and `fail-on-destroy: protected` fails the step only on them. ([#11](https://github.com/leohori/terragrunt-plan-summary/pull/11))

## [0.4.0] - 2026-12-11

### Added

- Security-sensitive AWS changes are flagged in the comment: ingress opened to the internet, IAM wildcards and `AdministratorAccess`, public resource and trust policies, S3 public access, missing encryption, KMS key deletion or rotation off, and logging turned off. Only risk introduced by the plan is reported. New inputs `security-checks` and `fail-on-security-findings`, and outputs `has-security-findings` and `security-findings`. ([#9](https://github.com/leohori/terragrunt-plan-summary/pull/9))

### Fixed

- The comment and job summary always stay within GitHub's size limits and keep the destroy warning when the unit table is cut. Plan values render as literal text. ([#9](https://github.com/leohori/terragrunt-plan-summary/pull/9))

## [0.3.0] - 2026-12-10

### Added

- The comment shows the Terraform version of the plans and how many resources stay unchanged, and warns when units were planned with different Terraform versions. ([#3](https://github.com/leohori/terragrunt-plan-summary/pull/3))

## [0.2.0] - 2026-12-10

### Added

- `fail-on-destroy` input: fails the step when a unit destroys or replaces a resource, after the comment and outputs are written. ([#1](https://github.com/leohori/terragrunt-plan-summary/pull/1))

## [0.1.0] - 2026-12-10

### Added

- First release: one sticky pull request comment built from the JSON plans of `terragrunt run --all plan --json-out-dir`, with a per-unit table, a destroy warning, the job summary and the `has-changes`, `has-destroys` and `changed-units` outputs.

[0.7.0]: https://github.com/leohori/terragrunt-plan-summary/releases/tag/v0.7.0
[0.6.0]: https://github.com/leohori/terragrunt-plan-summary/releases/tag/v0.6.0
[0.5.0]: https://github.com/leohori/terragrunt-plan-summary/releases/tag/v0.5.0
[0.4.0]: https://github.com/leohori/terragrunt-plan-summary/releases/tag/v0.4.0
[0.3.0]: https://github.com/leohori/terragrunt-plan-summary/releases/tag/v0.3.0
[0.2.0]: https://github.com/leohori/terragrunt-plan-summary/releases/tag/v0.2.0
[0.1.0]: https://github.com/leohori/terragrunt-plan-summary/releases/tag/v0.1.0
