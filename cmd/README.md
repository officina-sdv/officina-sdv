<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# The platform's own services

`cmd/`

This folder holds the Go commands that run inside a lab as platform services. The deployer has
its own folder, [`bootloader/`](../bootloader/README.md).

| Path | What it is |
|---|---|
| `officina-handshake/` | Connects the tools of the lab to single sign-on, the secret store and the S3 store. It runs as jobs that can always be run again, and also handles the renewal of generated secrets and the break-glass alerts |
| `officina-sweeper/` | An inactive placeholder service that serves a health endpoint only |

Each command has a `Containerfile` for its image. The images are deployed by the charts in
[`charts/`](../charts/README.md): `charts/platform/handshake` and `charts/officina-sweeper`.
Shared packages are in [`internal/`](../internal/README.md).
[Installed components](../docs/reference/components.md) shows where each service sits in a lab.

## Build and test

From the repository root:

```sh
make unit    # the Go unit tests, with at least 80 % line coverage for the core services
make images  # build the project images locally (no push)
make repro   # build the project images twice and compare the digests
```
