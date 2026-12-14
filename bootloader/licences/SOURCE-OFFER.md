<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Source offer for the officina-bootloader image

The officina-bootloader image contains software licensed under the GNU General
Public License (GPL). This file tells you where to get the complete corresponding
source code of that software, for the exact versions in the image. The versions
are listed in `inventory.yaml` in this directory.

## How the source is provided

- **With each release**: the source archives of every GPL-licensed component and
  distribution package in the image are published as assets of the release on
  <https://github.com/officina-sdv/officina-sdv/releases>, next to the image.
- **On request**: for at least three years after the last release that contains
  a given version, the Officina SDV maintainers provide that source to anyone who
  asks, at no charge beyond the cost of the medium. Open an issue on
  <https://github.com/officina-sdv/officina-sdv/issues> titled "Source request"
  and name the image digest.

## Where each part comes from

The upstream artefacts below are the ones the image is built from; their SHA-256
values are recorded in `charts/officina-sdv/components.lock.yaml` and
`bootloader/requirements.txt` of the source repository.

| Software | Licence | Source |
|---|---|---|
| ansible-core 2.21.5 | GPL-3.0-or-later | `ansible_core-2.21.5.tar.gz` from <https://pypi.org/project/ansible-core/2.21.5/#files> |
| ansible.posix 2.2.2 | GPL-3.0-or-later | `ansible-posix-2.2.2.tar.gz` from Ansible Galaxy, <https://galaxy.ansible.com/ui/repo/published/ansible/posix/?version=2.2.2> |
| Debian packages of the base image (Debian 13 slim) | per package, see `inventory.yaml` | The Debian snapshot archive the base image was built from: <https://snapshot.debian.org/archive/debian/20261027T000000Z/> (source packages under `pool/`, by the source package name and version in `inventory.yaml`) |
| Debian packages added to the base image | per package, see `inventory.yaml` | The pinned Debian snapshot recorded in the component lock (`distributionSnapshot.url` of the `officina-bootloader` entry), from which the image installs them, listed in `bootloader/distribution-packages.txt` |

Distribution packages are shipped unmodified. Their licence and copyright notices
are in `/usr/share/doc/<package>/copyright` in the image.
