<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Licence approvals

The components and distribution packages under a GPL or AGPL licence that Officina SDV ships,
and the conditions it ships them under, from `licence-approvals.yaml`. This page is generated with
`make bom`; do not edit it by hand.

## Components

| Component | Licence | Scope | Approved by | Date |
|---|---|---|---|---|
| ansible-core | GPL-3.0-or-later | officina-bootloader image, run as a separate program | Officina SDV maintainers | 2026-10-29 |
| ansible-posix | GPL-3.0-or-later | officina-bootloader image, run as a separate program | Officina SDV maintainers | 2026-10-29 |
| barman | GPL-3.0-only | Unmodified upstream image postgresql (CloudNativePG PostgreSQL operand image), as shipped by its project | Officina SDV maintainers | 2026-10-30 |
| ceph-iscsi | GPL-3.0-only | Unmodified upstream images ceph and rook-ceph-image, as shipped by their projects | Officina SDV maintainers | 2026-10-30 |
| com.mysql:mysql-connector-j | Apache-2.0 AND BSD-3-Clause AND EPL-1.0 AND GPL-2.0-only AND LGPL-2.1-only AND Unicode-DFS-2015 | Unmodified upstream image keycloak, as shipped by its project | Officina SDV maintainers | 2026-10-30 |
| golangci-lint | GPL-3.0-only | CI tool, not shipped | Officina SDV maintainers | 2026-10-30 |
| yamllint | GPL-3.0-or-later | CI tool, not shipped | Officina SDV maintainers | 2026-10-30 |
| ansible-lint | GPL-3.0-or-later | CI tool, not shipped | Officina SDV maintainers | 2026-10-30 |

### ansible-core

The deployer configures the lab servers with Ansible playbooks. ansible-core runs as its own process inside the deployer image and is never linked to or modified by the deployer's code.

Conditions:

- Installed unmodified from hash-checked upstream artefacts (pip --require-hashes).
- Licence notices are kept in the image under /usr/share/officina/licences/.
- A source offer is in the image, and the source archives are published with each release.

### ansible-posix

The Ansible playbooks of the deployer use modules of the ansible.posix collection (for example mount and sysctl), which run inside Ansible's own process and are never linked to or modified by the deployer's code.

Conditions:

- Installed unmodified from the hash-checked upstream collection tarball.
- Licence notices are kept in the image under /usr/share/officina/licences/.
- A source offer is in the image, and the source archives are published with each release.

### barman

The CloudNativePG PostgreSQL image ships Barman, the backup tool its operator runs inside the database pods. It is part of the upstream image and is used as shipped.

Conditions:

- The upstream image is shipped unmodified, pinned by digest in the component lock.
- Never linked to or modified by project code.
- Inventoried, with its licence, by the image's SBOM.

### ceph-iscsi

The Ceph and Rook images ship the ceph-iscsi Python package as part of the Ceph distribution. The lab does not use the iSCSI gateway; the package is present only because the upstream images include it.

Conditions:

- The upstream images are shipped unmodified, pinned by digest in the component lock.
- Never linked to or modified by project code.
- Inventoried, with its licence, by each image's SBOM.

### com.mysql:mysql-connector-j

The Keycloak image bundles the MySQL JDBC driver among its database drivers. The lab runs Keycloak on PostgreSQL, so the driver is present only because the upstream image includes it.

Conditions:

- The upstream image is shipped unmodified, pinned by digest in the component lock.
- Never linked to or modified by project code.
- Inventoried, with its licence, by the image's SBOM.

### golangci-lint

The Go linter that `make lint` runs in CI and on contributor workstations. It is not part of any image or of the lab.

Conditions:

- Installed unmodified from the hash-checked upstream release archive.
- Never shipped in an image or in the lab, and never linked to project code.

### yamllint

The YAML linter that `make lint` runs in CI and on contributor workstations. It is not part of any image or of the lab.

Conditions:

- Installed unmodified with pip from hash-pinned upstream packages.
- Never shipped in an image or in the lab, and never linked to project code.

### ansible-lint

The Ansible linter that `make lint` runs on the deployer's playbooks in CI and on contributor workstations. It is not part of any image or of the lab.

Conditions:

- Installed unmodified with pip from hash-pinned upstream packages.
- Never shipped in an image or in the lab, and never linked to project code.

## Class distribution-packages

Licences: GPL-1.0-only, GPL-1.0-or-later, GPL-2.0-only, GPL-2.0-or-later, GPL-3.0-only, GPL-3.0-or-later.

Scope: Unmodified distribution packages of locked base images, and installed on them from a pinned distribution snapshot.

Container base images and upstream component images contain operating system packages under GPL and AGPL licences (for example the C library tools, the shell and coreutils). They are shipped as the distribution builds them and are never part of the project's own code.

Conditions:

- Shipped unmodified, from the pinned base image digest or the pinned distribution snapshot.
- Never linked to or modified by project code.
- Inventoried per image, with their licences, by the image's SBOM.
- Licence notices are kept in the image, with the source offer of the deployer image for the deployer image's distribution packages.
- Language packages and packages from unpinned sources are not covered.

Approved by Officina SDV maintainers on 2026-10-30.
