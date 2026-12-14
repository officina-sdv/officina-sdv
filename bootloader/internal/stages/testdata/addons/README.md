<!-- SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0 -->

# Add-on fixtures

Small stand-ins for the cluster add-ons that the deployer installs in stage 1, laid out like
`bootloader/addons/`:

- `<add-on>/chart/`: the Helm chart, rendered with the Helm SDK.
- `<add-on>/values.yaml`: the add-on's values. Image fields are written as lock placeholders,
  which the deployer replaces before rendering:
  - `lock-image:<component>`: the full reference by digest;
  - `lock-repository:<component>` and `lock-digest:<component>`: its repository and digest.
  The reference is the upstream source by its locked digest, or, when re-pointed, the lab mirror
  reference `harbor.<zone>/officina-mirror/<path>@<digest>` with the same digest.
- `gateway-api-crds/standard-install.yaml`: a plain manifest, applied as it is; its SHA-256 must
  equal the digest of the lock entry with the same name.

`lock.yaml` is the component lock of these fixtures. The lab values of a run are merged over
each add-on's values.
