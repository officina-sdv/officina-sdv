<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Installed components

An Officina SDV lab is built only from pinned components. This page lists them by layer,
explains how they are pinned and shows how to list what actually runs on your lab.

## Components by layer

| Layer | Installed by | Components |
|---|---|---|
| Operating system and Kubernetes | stage 1 | RKE2 (Kubernetes, etcd, containerd) with its core images |
| Cluster add-ons | stage 1 | Gateway API CRDs, Cilium (network, network policies, ingress address and gateway), CoreDNS, metrics-server |
| Cluster infrastructure | stage 2 | local-path-provisioner, cert-manager |
| Foundation services | stage 3 | OpenBao (secret store), Harbor with Trivy (image registry and scanner), External Secrets, Argo CD, officina-sweeper |
| Admission and storage | GitOps | Kyverno (signature and Pod Security admission), Rook and Ceph with its CSI drivers (block and S3 storage), CloudNativePG with PostgreSQL |
| Identity | GitOps | Keycloak operator and Keycloak (single sign-on) |
| Workflows | GitOps | Kueue, Argo Events with NATS, Argo Workflows |
| Audit | GitOps | Fluent Bit (the audit collector and the secret store's audit sidecar) |
| Platform services | GitOps | officina-handshake (connects the tools to single sign-on, the secret store and the S3 store) |
| Deployer | your machine | `officina-bootloader`, with OpenTofu, Ansible and the other tools it runs inside its image |

## How versions are pinned

Every component is listed in the component lock,
[`charts/officina-sdv/components.lock.yaml`](../../charts/officina-sdv/components.lock.yaml), with
an exact version and a digest: images by their index digest, Helm charts by their digest or
archive checksum, binaries and manifests by their SHA-256. Version ranges and floating tags such
as `latest` are not allowed. The deployer refuses an artefact whose digest does not match the
lock and stops with exit status `8`.

During stage 3 the deployer copies every pinned image into the lab's registry under
`harbor.<zone>/officina-mirror/`, keeping its digest, waits for its vulnerability scan and signs
it with the platform key. From then on the cluster admits only signed images, referenced by
digest. A newer version reaches the lab only through a new release of the repository, with a new
lock.

### Images that run without the platform signature

A few components start before the lab registry and the signing key exist, so their images cannot
be signed copies. They are listed in
[`charts/officina-sdv/bootstrap-exceptions.yaml`](../../charts/officina-sdv/bootstrap-exceptions.yaml),
each for one namespace only, in one of two ways:

- **By repository** (`images`): the Kubernetes control plane, local-path-provisioner,
  cert-manager and the registry itself. A pod of the namespace is not verified when every one of
  its images comes from a listed repository. With one other image in it, the whole pod is
  verified.
- **By pinned image** (`pinnedImages`): the secret store. Only the secret store's own image at
  the digest of the component lock is not verified, with or without a tag before the digest.
  Every other image in namespace `openbao` must be a signed copy from the lab registry: the
  audit forwarder that runs beside the secret store, init containers and any other pod. The same
  repository at another digest or by tag is verified like any image, and so refused. The pinned
  image itself is refused in every other namespace.

Admission does not contact the upstream registry for a pinned image, so the secret store starts
and restarts while that registry is out of reach. `make exceptions` checks that the pinned digest
is the digest of the lock: a new version of the secret store changes both files in the same
release. The smoke check `smoke.signatures` applies the same rule to the containers that run.

## List what runs

`officina-bootloader versions` prints the component manifest of the running lab. Administrators
and auditors may run it, and it changes nothing:

```sh
officina-bootloader versions
```

The output has one line per pinned component (name, kind, version and digest), including the
deployer's own image, followed by a summary line and one line per deviation:

```text
cilium-agent                             image    v1.20.4                      sha256:…
...
<n> component(s), <n> running container(s), 0 deviation(s)
```

A deviation is a running container that does not match the lock. Pods that have ended (phase
`Succeeded` or `Failed`, such as a completed hook Job kept until the next sync) run nothing and
are not listed. Its line names the image and the reason:

| Reason | Meaning |
|---|---|
| `not-by-digest` | the container was started by tag, not by digest |
| `not-in-lock` | the image is not a pinned component of the lab |
| `digest-mismatch` | the image has another digest than the pinned one |
| `unsigned` | the image is not signed with the platform key |

With any deviation `versions` exits with status `5`. Admission normally prevents all four, so a
deviation is worth a closer look.

For a ticket, an audit or a comparison between two dates, write the manifest as one JSON document:

```sh
officina-bootloader versions --output json > versions.json
```

The document has three lists: `components[]` (`name`, `kind`, `version`, `digest`, and for
images the signed `mirror` reference), `running[]` (`namespace`, `pod`, `container`, `image`,
`imageID`) and `deviations[]` (`namespace`, `pod`, `container`, `image`, `reason`). Every
installation record in the bucket `officina-evidence` holds the same manifest, as it was when the
installation finished.
