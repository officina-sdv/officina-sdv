<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Configuration reference: `lab.yaml`

`officina-bootloader` reads one configuration file, `lab.yaml`, from `/etc/officina/` inside its
container (the `config/` directory of your lab directory; see the
[deployment guide](../deployment_guide.md#the-lab-directory)). Another path can be given with
`--config <path>`.

The file holds no secrets. Secret material, the CA private key and the SSH private key, is
named only by the path of a file mounted under `/run/secrets/officina/`. Each such file must
exist, be a regular file and have mode `0600` or narrower. A private key, password or token
written into `lab.yaml` itself is refused.

`officina-bootloader plan` validates the file before anything else. Every problem is reported
with the field path and the reason, for example `servers[3].pool: unknown node pool; must be one
of platform, storage, build, rbe, vecu, sim, rt-hil, ai`, and the command exits with status `2`.
No file content is ever printed. Unknown fields are refused.

## Example

A lab of four servers: three control-plane servers in the `platform` pool and one simulation
server, with every optional section at its default.

```yaml
apiVersion: bootloader.officina-sdv.github.io/v1alpha1
kind: LabConfig
lab:
  name: lab1
  dnsZone: lab1.example.org
ingress:
  address: 192.0.2.50
servers:
  - hostname: node1
    address: 192.0.2.11
  - hostname: node2
    address: 192.0.2.12
  - hostname: node3
    address: 192.0.2.13
  - hostname: sim1
    address: 192.0.2.21
    pool: sim
certificateAuthority:
  certificate: /etc/officina/lab-ca-chain.crt
  privateKey:
    path: /run/secrets/officina/lab-ca.key
administrator:
  email: lab-admin@example.org
  name: Lab Administrator
access:
  user: officina
  sshPrivateKey:
    path: /run/secrets/officina/ssh-key
  knownHosts: /etc/officina/known_hosts
# Optional sections, shown with their defaults:
# git:
#   url: https://github.com/officina-sdv/officina-sdv.git
#   revision: <the commit the deployer image was built from>
# evidence:
#   retentionDays: 1095
# secrets:
#   maxAgeDays: 30
# conformance:
#   enabled: false
```

## Fields

### Top level

| Field | Type | Required | Value |
|---|---|---|---|
| `apiVersion` | string | yes | `bootloader.officina-sdv.github.io/v1alpha1` |
| `kind` | string | yes | `LabConfig` |
| `lab` | mapping | yes | [Lab](#lab) |
| `ingress` | mapping | yes | [Ingress](#ingress) |
| `servers` | list | yes, except with `existingCluster` | [Servers](#servers), at least three |
| `certificateAuthority` | mapping | yes | [Certificate authority](#certificate-authority) |
| `administrator` | mapping | yes | [Administrator](#administrator) |
| `access` | mapping | yes, except with `existingCluster` | [Server access](#server-access) |
| `git` | mapping | no | [Git source](#git-source) |
| `evidence` | mapping | no | [Evidence](#evidence) |
| `secrets` | mapping | no | [Generated secrets](#generated-secrets) |
| `conformance` | mapping | no | [Test lab](#test-lab) |
| `profile` | string | no | [Profile](#profile): `small`, `minimum` (the default) or `reference` |
| `existingCluster` | mapping | no | [Existing cluster](#existing-cluster), test labs only |

### Profile

The profile is the set of values a lab is installed with: the server minimums that `plan`
checks, the replicas, resources and sizes of the platform components, and the checks that apply.
The profile files are in the deployer image under `charts/officina-sdv/profiles/`:
`defaults.yaml` holds the server minimums and the checks that do not apply, every component
value has its default in the values file of its chart or module, and the file of a profile holds
only the values that differ. Every profile keeps three servers, three etcd members, three Ceph
monitors and OSDs with pools of size 3, and three OpenBao Raft members.

| Field | Type | Required | Default | Validation |
|---|---|---|---|---|
| `profile` | string | no | `minimum` | `small`, `minimum` or `reference` |

- **`minimum`**: the lab profile for evaluation on modest hardware; it is the defaults.
- **`reference`**: the reference hardware, on which the installation time is measured.
- **`small`**: test labs only. It needs `conformance.enabled: true` and is not supported for
  labs used for work: three small virtual servers on one workstation, or an
  [existing cluster](#existing-cluster) (see the [test-lab guide](../guides/test-lab.md)). The
  installation time is recorded without its limit, and the scenarios `conf.install-time` and
  `conf.ceph-node-loss` do not apply.

The server minimums of each profile (memory as the operating system reports it, `MemTotal`;
sizes as `lsblk` reports the partitions):

| Check | `small` | `minimum` | `reference` |
|---|---|---|---|
| CPU cores | 8 | 16 | 32 |
| Memory | 15 GiB | 62 GiB (a 64 GiB server) | 125 GiB (a 128 GiB server) |
| OS partition | 50 GiB | 100 GiB | 180 GiB |
| `officina-data` | 70 GiB | 300 GiB | 550 GiB |
| `officina-ceph` | 100 GiB | 500 GiB | 1100 GiB |
| Data disk not NVMe | warning | warning | stops `apply` |
| Link below 10 GbE | not checked | warning | stops `apply` |

`profile: small` without `conformance.enabled: true` is refused with exit status `2`:

```text
profile: the small profile is allowed only on test labs; set conformance.enabled: true
```

The profile is fixed at the first installation. Stage 2 records it, with the target (`servers`,
or `kind` on an existing cluster), in the ConfigMap `officina-gateway/lab-profile`; a lab
installed before the field existed counts as `minimum`. On an installed lab a different profile
is the apply blocker `profile.changed`, `plan` exits with status `3`, and `apply` refuses before
any change:

```text
profile: switching it on an installed lab needs a lab reset; restore the previous value (minimum), or export the evidence and reset the lab with destroy to install with the new value
```

### Existing cluster

Test labs only, with `profile: small`: the platform stages are installed onto an existing local
cluster created with kind, instead of onto servers. `servers` and `access` must then be absent.
The [test-lab guide](../guides/test-lab.md) creates such a cluster and explains what it does not
cover.

| Field | Type | Required | Validation |
|---|---|---|---|
| `existingCluster.kubeconfig.path` | string | yes | path under `/run/secrets/officina/`. The cluster's administrator kubeconfig, used only to obtain the run's one-hour client certificate |
| `existingCluster.cephDevices` | list | yes | at least three entries `{node, device}`: one loop device (`/dev/loop<n>`) per node for its object-store daemon |

### Lab

| Field | Type | Required | Validation |
|---|---|---|---|
| `lab.name` | string | yes | a DNS label: lower-case letters, digits and `-`, at most 63 characters, starting and ending with a letter or digit. It names the lab in every record the platform keeps |
| `lab.dnsZone` | string | yes | a DNS zone such as `lab1.example.org`. Every tool of the lab gets a name under it, and `*.<zone>` must resolve to `ingress.address` |

### Ingress

| Field | Type | Required | Validation |
|---|---|---|---|
| `ingress.address` | string | yes | an IPv4 or IPv6 address on the servers' network, not used by any server. Every web tool and the HTTP redirect answer on it |

### Servers

One entry per server. The list needs at least three entries; host names and addresses must be
unique.

| Field | Type | Required | Default | Validation |
|---|---|---|---|---|
| `servers[].hostname` | string | yes | | a DNS label; the node name in the cluster |
| `servers[].address` | string | yes | | an IPv4 or IPv6 address that the deployer reaches over SSH |
| `servers[].pool` | string | no | `platform` | one of `platform`, `storage`, `build`, `rbe`, `vecu`, `sim`, `rt-hil`, `ai`. The node gets the label `officina-sdv.github.io/pool=<pool>`; a node of any pool other than `platform` also gets the taint `officina-sdv.github.io/pool=<pool>:NoSchedule`, so only workloads that tolerate it run there |
| `servers[].controlPlane` | boolean | no | `true` for the first three servers, `false` after | whether the server runs the Kubernetes control plane; the others join as workers. A lab keeps at least three control-plane servers. See [Node pools](node-pools.md) |

### Certificate authority

The certificate authority from which the lab issues every certificate it serves. It cannot be
changed once the lab is installed: on an installed lab, `plan` compares the configured
certificate and its public key with the ones the lab was installed with and, if either differs,
reports the apply blocker `ca.changed` and exits with status `3`; `apply` refuses before any
change.

| Field | Type | Required | Validation |
|---|---|---|---|
| `certificateAuthority.certificate` | string | yes | absolute path inside the container of a PEM file: the CA certificate, optionally followed by its chain up to the root. The certificate must be valid, a CA, and allowed to sign certificates |
| `certificateAuthority.privateKey.path` | string | yes | path of the CA's PEM private key, a file directly under `/run/secrets/officina/` with mode `0600` or narrower. It must match the certificate's public key. Only the path and the fingerprint of the public key are ever recorded |

### Administrator

The lab's first administrator.

| Field | Type | Required | Validation |
|---|---|---|---|
| `administrator.email` | string | yes | an e-mail address |
| `administrator.name` | string | no | at most 128 characters |

### Server access

How the deployer reaches the servers.

| Field | Type | Required | Validation |
|---|---|---|---|
| `access.user` | string | yes | the account on every server: a user name of lower-case letters, digits, `_` and `-`, at most 32 characters. It must accept the key below and may run commands as root with `sudo` without a password |
| `access.sshPrivateKey.path` | string | yes | path of an unencrypted SSH private key, a file directly under `/run/secrets/officina/` with mode `0600` or narrower |
| `access.knownHosts` | string | yes | absolute path inside the container of a known-hosts file with the host key of every server. A server whose host key differs is refused |

### Git source

The Git repository and revision from which the platform's GitOps applications are installed.

| Field | Type | Required | Default | Validation |
|---|---|---|---|---|
| `git.url` | string | no | `https://github.com/officina-sdv/officina-sdv.git` | an absolute URL |
| `git.revision` | string | no | the commit the deployer image was built from | a commit SHA of 40 lower-case hexadecimal digits; branch and tag names are refused |

### Evidence

| Field | Type | Required | Default | Validation |
|---|---|---|---|---|
| `evidence.retentionDays` | integer | no | `1095` (three years) | between `1` and `3650`. How long the platform's installation records and audit log are kept write-once |

### Generated secrets

| Field | Type | Required | Default | Validation |
|---|---|---|---|---|
| `secrets.maxAgeDays` | integer | no | `30` | between `7` and `365`. The maximum age of every generated secret that the platform can rotate |

### Test lab

A test lab is a lab on which the project's conformance suite runs. Leave this section out, or
set `enabled: false`, on every lab used for work.

| Field | Type | Required | Default | Validation |
|---|---|---|---|---|
| `conformance.enabled` | boolean | no | `false` | `true` or `false`. With `true`, the lab also gets what only the conformance scenarios use and no platform function needs: the namespace `officina-conformance` with its service account and the S3 role `conformance-writer`, which stores conformance results under `conformance/` in the evidence bucket; a CA issuer for one-hour test certificates and the gateway listener for `conf-renewal.<zone>`, which serves such a certificate; the OpenBao role `officina-smoke`, which may read and write only under `kv/officina/smoke/`; the conformance runner's own credentials (see below); and the matching rights of Argo CD's controller. With `false`, none of these exists |
| `conformance.handshakeImage` | string | no | none | Test labs only (`conformance.enabled: true`, otherwise exit `2`): a test-only `officina-handshake` image by digest, `<registry>/<repository>@sha256:<digest>`, for testing before a release pins one. It is used only while the component lock pins no `officina-handshake` image, and is refused when the lock pins one. The deployer copies it into the lab registry under its own repository path (the reference without the registry host), scans and signs it like a pinned image, and every GitOps application that runs it uses that mirrored reference |

`conformance.enabled` is fixed at the first installation. Stage 2 of the first `apply` records
it in the ConfigMap `officina-gateway/lab-conformance`. On an installed lab, `plan` compares the
configured value with it; a different value is the apply blocker `conformance.changed`, `plan`
exits with status `3`, and `apply` refuses before any change. The message names the value the
lab was installed with:

```text
conformance.enabled: switching it on an installed lab needs a lab reset; restore the previous value (false), or export the evidence and reset the lab with destroy to install with the new value
```

To switch it, restore the previous value, or export the evidence, reset the lab and install it
again with the new value.

**The conformance runner's credentials.** On a test lab the conformance runner uses its own
credentials, which it reads from the namespace `officina-conformance`:

- the Keycloak client `officina-conformance` in realm `officina` (confidential, service account
  only). It may manage only the members of the group `smoke`, which holds only users named
  `smoke-…`, and may add those members to the platform groups and remove them again. The
  handshake job writes its client ID and secret to the Secret
  `officina-conformance/officina-conformance-keycloak`, and the secret rotation renews it like
  every client secret;
- the OpenBao role `officina-conformance`, bound to the service account `officina-conformance`,
  which may read and list secret metadata under `kv/officina/` and never a value.

The checks `smoke.sso` and `smoke.secret-age` use these credentials when the runner runs them.

## Files the configuration names

| File | Directory of the lab | Path in `lab.yaml` | Mode |
|---|---|---|---|
| CA certificate (with its chain) | `config/` | `/etc/officina/<file>` | readable |
| Known-hosts file | `config/` | `/etc/officina/<file>` | readable |
| CA private key | `secrets/` | `/run/secrets/officina/<file>` | `0600` or narrower |
| SSH private key | `secrets/` | `/run/secrets/officina/<file>` | `0600` or narrower |

`plan` checks every one of them before it contacts a server; a missing, unreadable or too-open
file, a key that does not match the CA certificate, or a file that does not hold the expected
kind of content is reported with the field and the reason, and the command exits with status `2`.
