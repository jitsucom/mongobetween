# Contributing

## Workflow

All changes go through a pull request with at least one required review before merge.
Branch protection enforces this on `master`.

## Common Principles

**Branch naming:** Use a type prefix — `feat/`, `fix/`, `chore/`. Example: `fix/connection-leak`.

**Merging policy:** When working on a feature branch, never merge `master` into it —
always rebase your branch onto the latest `master`. When merging a PR into `master`,
either "Create a merge commit" (the default) or "Rebase and merge" is fine. Squash merge
stays off; if you want to squash overly granular commits, do it locally before opening
the PR.

**Commit style:** [Conventional commits](https://www.conventionalcommits.org/) —
`type(scope): description`.
