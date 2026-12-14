<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Contributing

Thank you for helping with Officina SDV. This page explains how to prepare a change so that it can
be reviewed and merged. Everyone taking part follows the [code of conduct](code-of-conduct.md).
Report security problems privately as described in [SECURITY.md](../SECURITY.md), never in a public
issue.

## Before you start

- Open an issue, or comment on one, to agree on the change before you spend time on it.
- Work on a branch named `feature/<name>` from `development`; see the
  [branching strategy](branching_strategy.md).
- You need Go (the version in `go.mod`), GNU Make and Git. The checks install their other tools
  from the component lock `charts/officina-sdv/components.lock.yaml`.

## Licence headers

Every new file carries the licence header: `SPDX-License-Identifier: Apache-2.0` and the line
`SPDX-FileCopyrightText: <year> The Officina SDV Authors`, as a comment where the file format allows
one, and as a top-level `"$comment"` in JSON schemas. Files that cannot carry a comment (JSON and
NDJSON fixtures, images) are covered by an annotation in `REUSE.toml` at the repository root.
Upstream files committed unchanged, such as the chart dependency archives below, keep their upstream
licence and copyright through an `override` annotation in `REUSE.toml`.

## Chart dependencies

The upstream charts that the platform charts depend on are committed as the locked archives in
`charts/platform/<chart>/charts/`. Argo CD renders the charts from Git, and its repository server
reaches only the Git host, never an upstream chart repository. A chart from an OCI repository is
locked by its manifest digest, so its manifest is committed as well, in
`charts/officina-sdv/chart-manifests/`.

When you change a dependency in a `Chart.yaml` and its entry in the component lock, run
`make chart-deps`: it downloads the locked archive (and manifest), checks it against the lock and
replaces the earlier version. Commit the result together with a `REUSE.toml` annotation that gives
the upstream licence and copyright. `make lockcheck` fails if a dependency's archive is missing,
not in Git, not the locked one, or not a dependency of the chart.

## Run the checks

The same checks run on every pull request. Run them before you push; each one stops with a
non-zero status and names what is wrong.

```sh
make lint
```

runs the linters: golangci-lint for Go, yamllint, ansible-lint for the deployer's playbooks, and
`tofu validate` for its OpenTofu modules.

```sh
make unit
```

runs the Go unit tests and fails below 80 % line coverage for the deployer and the handshake
service.

```sh
make spdx
```

checks the licence header of every tracked file.

Further targets (`make charts`, `make schemas`, `make lockcheck`, `make docs-commands` and others)
cover the Helm charts, the public schemas, the component lock and the commands shown in the
documentation; `make help` lists them all. A command you add to a page under `docs/` must be
registered in `conformance/docs-commands.yaml`; `make docs-commands` tells you which entry is
missing.

## Sign off every commit

By contributing you certify the Developer Certificate of Origin
(<https://developercertificate.org/>): that you wrote the change or have the right to submit it
under the project's licence. Certify it by signing off every commit:

```sh
git commit -s
```

which adds a `Signed-off-by:` line with your name and e-mail. Every commit of a pull request must
carry it; a check of the pull request refuses commits without it. Write commit messages that say
what the change does for users, in plain product terms.

## Signed commits

Commits merged to the protected branches `development` and `main` must also be signed
cryptographically. Configure a signing key in Git (an SSH key or a GPG key, with `gpg.format`,
`user.signingkey` and `commit.gpgsign` set in your Git configuration) and add the same key to your
GitHub account as a signing key, so that GitHub shows your commits as verified. Branch protection
enforces this on the server; the sign-off check above does not look at signatures.

## Pull requests

- Open the pull request against `development`.
- Describe the change and how you tested it.
- Keep pull requests small; one concern per pull request is easiest to review.
- A maintainer reviews it once every check is green.
