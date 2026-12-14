<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Build and release scripts

`ci/`

This folder holds the scripts behind the image builds and the releases, and the pinned
requirements of the lint tools. The checks of a pull request are not here: the workflow
`.github/workflows/ci.yml` runs the `make` targets of the repository root, and the checks
themselves are in [`conformance/`](../conformance/README.md).

| Path | What it holds |
|---|---|
| `skeleton-image.sh` | Builds the deployer image from the current commit and pushes it by digest to a local registry of a test lab |
| `release/` | The maintainer release scripts: build, push, sign and attest the project images and the deployer, then pin them in the component lock and the release notes. Their tests run with `make unit` |
| `requirements/` | The hashed Python requirements of yamllint and ansible-lint, recorded in the component lock |

## Use it

From the repository root:

```sh
make lint-tools      # install the lint tools from the component lock, as the lint job does
make deployer-image  # build the deployer image and push it by digest to a local registry (REGISTRY, default localhost:5000)
```

The release targets (`make release-images`, `make pin-images`, `make release-deployer`,
`make pin-deployer`) are for maintainers on the project's test lab. They refuse to run in
public CI.
