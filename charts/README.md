<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# The Helm charts and the component lock

`charts/`

This folder holds what Argo CD installs on a lab once the deployer has handed over (stage 4 of
an installation), and the lock file that pins every component of the lab.

| Path | What it holds |
|---|---|
| `officina-sdv/` | The root GitOps application: one Argo CD Application per platform component, ordered in sync waves. A wave starts only when every Application of the previous wave is healthy |
| `officina-sdv/components.lock.yaml` | The component lock: every image, chart, binary and tool with its version and digest |
| `officina-sdv/profiles/` | The values of the lab profiles `small`, `minimum` and `reference` |
| `officina-sdv/sbom/`, `officina-sdv/chart-manifests/` | The SBOMs of the locked images, and the manifests of charts that come from an OCI repository |
| `officina-sdv/bootstrap-exceptions.yaml`, `officina-sdv/vulnerability-exceptions.yaml` | The reviewed exception lists |
| `platform/` | One chart per platform component: namespaces, admission control, secret delivery, databases, the S3 store, the identity provider, the workflow tools, the audit collector, `officina-handshake`, and the smoke and test-lab content |
| `officina-sweeper/` | The chart of the placeholder service `officina-sweeper`, installed by the deployer at stage 3 |

The upstream charts that the platform charts depend on are committed as locked archives in
`platform/<chart>/charts/`, so that Argo CD renders everything from Git.

The deployer in [`bootloader/`](../bootloader/README.md) installs the root application; the
services in [`cmd/`](../cmd/README.md) are packaged here. For the components by layer, see
[Installed components](../docs/reference/components.md) and the
[bill of materials](../docs/bom/README.md).

## Check the charts

From the repository root:

```sh
make charts      # lint and render every chart and validate the output
make lockcheck   # check the component lock, its SBOMs, the licence approvals and the committed chart dependencies
make chart-deps  # after a dependency change: download the locked archives to commit
```

[Contributing](../docs/contributing.md#chart-dependencies) explains how to change a dependency.
