# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Before you start

For anything bigger than a small fix, open an issue first so we can agree on the approach.

## Development

Requirements: Node 24. There are no dependencies to install.

```bash
npm test
```

- Keep the action free of runtime dependencies.
- Add or update a test for every behavior change. `test/fixtures/stack` holds real plans from `terragrunt run --all plan --json-out-dir`. To add a fixture, generate it the same way and keep only the fields the action reads.
- Pin third-party actions in workflows to a commit SHA, with the tag in a comment.

## Pull requests

- One change per pull request, with a clear title.
- Describe what changes for users. If an input, an output or the comment format changes, update the README.
- CI runs the tests on every pull request. The self-test, which posts the summary comment, runs only for branches in this repository, because pull requests from forks get a read-only token.
