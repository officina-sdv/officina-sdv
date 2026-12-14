<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Network

This page lists what an Officina SDV lab exposes, what it needs to reach, and which ports its
servers use among themselves.

## Host names

Every service is reached through the shared gateway on the ingress address of `lab.yaml`, under
the lab's DNS zone. The DNS wildcard `*.<zone>` points to the ingress address.

| Host name | Service |
|---|---|
| `argocd.<zone>` | Argo CD (GitOps) |
| `harbor.<zone>` | Harbor (image registry) |
| `bao.<zone>` | OpenBao (secret store) |
| `keycloak.<zone>` | Keycloak (single sign-on) |
| `s3.<zone>` | the S3 store (evidence, audit log, workflow artefacts) |
| `api.<zone>` | the Kubernetes API |

## Ports reachable from outside the lab

| Port | Where | What |
|---|---|---|
| 443 | ingress address | every host name above, over HTTPS |
| 80 | ingress address | a redirect to HTTPS only |
| 6443 | each server | the Kubernetes API |
| 22 | each server | SSH, for the deployer |

Nothing else is reachable from outside: the host firewall of each server drops every other
incoming connection.

## Certificates

- The named endpoints on 443 present certificates issued from **your** certificate authority, so
  browsers and tools that trust that CA connect without warnings.
- `api.<zone>` on 6443 presents a certificate from your CA as well. The Kubernetes API reached by a
  server's address, without the host name, presents the cluster's own certificate authority and
  refuses unauthenticated requests; use `api.<zone>` in kubeconfig files and tools.
- SSH (22) uses the servers' host keys, which the deployer checks against the pinned
  `config/known_hosts` file of the lab directory.

## Ports between the lab's servers

These ports are open only between the lab's own servers; the host firewall opens them to the
other servers' addresses and to nothing else. The smoke check `smoke.tls` scans them from outside
the lab and expects them closed.

| Port | What |
|---|---|
| 9345 | RKE2 node registration |
| 2379–2380 | etcd client and peer |
| 10250 | kubelet |
| 4240 | Cilium health |
| 8472 (UDP) | Cilium overlay (VXLAN) |
| 3300, 6789 | Ceph monitors |
| 6800–7300 | Ceph OSDs and managers |
| 10249–10259 | metrics of the Kubernetes components |

## Inside the cluster

Every platform namespace denies all incoming and outgoing traffic by default and allows only the
flows its tools need. Pods that call the Kubernetes API are allowed by a Cilium policy that names
the API server (Cilium's `kube-apiserver` entity) on port 6443, not by address, so the rule holds
whatever addresses the servers and the `kubernetes` Service have.

## What the lab needs to reach

The lab is not air-gapped. During installation and operation it reaches:

- the **Git host** of the repository named in `lab.yaml` (Argo CD reads the platform's
  configuration from it at the configured revision);
- the **container registries** of the pinned images (`docker.io`, `quay.io`, `ghcr.io`,
  `registry.k8s.io` and others listed in the component lock), while images are copied into the
  lab registry;
- the **vulnerability database** of the image scanner (Trivy), which the registry downloads and
  updates.

The deployer's machine needs SSH (22) and the Kubernetes API (6443) to every server, and HTTPS to
the host names above.
