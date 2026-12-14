<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Officina SDV documentation

## For administrators

Install, operate and reset a lab.

- [Deployment guide](deployment_guide.md): prerequisites, the lab configuration, `plan`, `apply`,
  the hand-over of the first installation, keeping the lab in shape and changing its configuration.
- [`officina-bootloader` command reference](user/officina-bootloader.md): every deployer command,
  its options, the role it needs, its output and its exit statuses.
- [Configuration reference](reference/configuration.md): every field of `lab.yaml`.
- [Platform roles](reference/roles.md): the eight roles and what each may do in every tool.
- [Node pools](reference/node-pools.md): the pools, and adding, moving and removing servers.
- [Network](reference/network.md): host names, exposed and inter-node ports, upstream sources.
- [Installed components](reference/components.md): the components by layer and how to list what
  runs.
- [Emergency access and recovery](guides/break-glass-and-recovery.md): the break-glass accounts,
  alerts, and work during an identity provider outage.
- [Recover a lost unseal key](guides/unseal-key-recovery.md).
- [Reset a lab](guides/lab-reset.md): the evidence export and the reset.
- [Release notes](release-notes/v0.1.0.md): what this release installs, its known limitations and
  how to verify the deployer image.

## For lab users

- [Using the lab](user/using-the-lab.md): signing in, the tools, the registry, the S3 store and
  the day-to-day deployer commands.
- [Your first workflow](user/example-first-workflow.md): build, sign and run an image on the lab.

## For auditors

- [Using the lab](user/using-the-lab.md#the-s3-store-evidence-and-artefacts): read access to the
  installation records and the audit log.
- [Installed components](reference/components.md) and `officina-bootloader versions`: what runs,
  compared with what is pinned.
- [Bill of materials](bom/README.md) and [licence approvals](bom/licence-approvals.md).
- [Reset a lab](guides/lab-reset.md#check-an-export-offline): checking an evidence export offline.

## For contributors

- [Contributing](contributing.md): licence headers, the checks, the sign-off.
- [Test labs on one workstation](guides/test-lab.md): the small profile on three virtual servers
  or on an existing kind cluster, for the conformance suite.
- [Branching strategy](branching_strategy.md).
- [Code of conduct](code-of-conduct.md).
- [Security policy](../SECURITY.md): reporting a vulnerability privately.
