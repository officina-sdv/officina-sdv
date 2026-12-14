<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# The deployer that installs a lab

`bootloader/`

This folder holds `officina-bootloader`, the deployer: one container that installs an Officina
SDV lab on three or more servers and keeps it in shape. It checks the servers, lists every
change with `plan`, and installs with `apply` in five stages.

![plan, then stages 1 to 5, then the installation record](../docs/images/install-stages.svg)

| Path | What it holds |
|---|---|
| `cmd/officina-bootloader/` | The deployer command: `plan`, `apply`, `smoke`, `versions`, `destroy` and the others |
| `ansible/` | Stage 1: the operating-system baseline and RKE2 (Kubernetes) on every server, and the playbook of the lab reset |
| `addons/` | The stage 1 cluster add-ons: Cilium, CoreDNS, metrics-server and the Gateway API definitions |
| `tofu/stage2-cluster-infra/` | Stage 2: local volumes, cert-manager, the CA issuer and the shared gateway |
| `tofu/stage3-foundation/` | Stage 3: Harbor, OpenBao, External Secrets, Argo CD and the root GitOps application |
| `internal/` | The deployer's Go packages: configuration, preflight, planner, stages, identity, evidence, audit |
| `schemas/`, `profiles/`, `kubecsr/` | Packages that the checks and the repository tooling share with the deployer |
| `Containerfile`, `distribution-packages.txt`, `requirements.txt` | The deployer image and its pinned packages |
| `licences/` | The licence notices and the source offer shipped in the image |

From stage 4 on, Argo CD installs the platform services from the charts in
[`charts/`](../charts/README.md). The checks of the deployer are in
[`conformance/`](../conformance/README.md).

## Use it

Administrators run the released image, not this source tree. The
[deployment guide](../docs/deployment_guide.md) explains how, and the
[command reference](../docs/user/officina-bootloader.md) describes every command, its output and
its exit statuses.

To work on the deployer, from the repository root:

```sh
make unit    # the Go unit tests, with at least 80 % line coverage for the core services
make lint    # golangci-lint, yamllint, ansible-lint and tofu validate
make images  # build the project images locally (no push)
```
