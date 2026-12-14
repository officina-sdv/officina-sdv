<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Branching strategy

Officina SDV uses three kinds of branches.

| Branch | Purpose | Who writes to it |
|---|---|---|
| `development` | The integration branch. Every change lands here first. | Maintainers, by merging reviewed pull requests |
| `feature/<name>` | One change, started from `development`. | The contributor |
| `main` | Tagged releases only. Each release is a tag on `main`. | Maintainers, by merging `development` for a release |

## Making a change

1. Start a branch `feature/<name>` from the current `development`, with a short name that says what
   the change is about.
2. Commit with a sign-off on every commit (see [Contributing](contributing.md)), and keep the
   branch up to date with `development`.
3. Open a pull request against `development`. It is merged once a maintainer approved it and every
   check is green.

## Releases

When `development` is ready for a release, a maintainer merges it into `main` and tags the merge
commit with the release version (for example `v0.1.0`). The release notes in
`docs/release-notes/` describe what the release installs and how to verify its deployer image.

Both `development` and `main` are protected: changes reach them only through reviewed pull
requests, and their commits must be signed.
