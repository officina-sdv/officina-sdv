<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Deployment guide

This guide is for the administrator who installs an Officina SDV lab. You prepare three servers
with only an operating system, write one configuration file, and run one container, the deployer
`officina-bootloader`, from your own machine. The deployer checks the servers, shows every change
it would make, and then installs the cluster and the platform services.

You will:

1. prepare the servers, the network, DNS and a certificate authority ([Prerequisites](#prerequisites));
2. get the deployer image and define the `officina-bootloader` command
   ([The deployer image](#the-deployer-image));
3. write `lab.yaml` ([Configure the lab](#configure-the-lab));
4. check the lab and review the changes with `officina-bootloader plan`
   ([Check the lab with plan](#check-the-lab-with-plan));
5. install with `officina-bootloader apply` ([Install with apply](#install-with-apply)).

Every field of `lab.yaml` is described in the [configuration reference](reference/configuration.md).

![The lab: users reach every tool through one gateway; the deployer installs the foundation, and GitOps installs the platform on three servers](images/lab-overview.svg)

## Prerequisites

### The lab directory

Keep everything of one lab in one directory on your machine. Create it first; the following
steps write into it:

```sh
mkdir -p lab1/config lab1/secrets lab1/state
```

```sh
cd lab1
```

| Directory | Mounted in the container at | Holds |
|---|---|---|
| `config/` | `/etc/officina` (read-only) | `lab.yaml`, `known_hosts`, the CA chain `lab-ca-chain.crt` |
| `secrets/` | `/run/secrets/officina` (read-only) | the CA private key `lab-ca.key` and the SSH private key `ssh-key`, each with mode `0600` |
| `state/` | `/var/lib/officina-bootloader` | the deployer's local state: the run lock, the time of the first `plan`, records waiting to be uploaded, and the one-time hand-over file of the first installation |

Every command in this guide runs from the lab directory.

### Servers

A lab needs at least three servers. Labs used for work use the profile `minimum` (the default)
or `reference` ([profiles](reference/configuration.md#profile)). Each server must meet the
minimums of the lab's profile:

| Resource | `minimum` | `reference` |
|---|---|---|
| CPU | 16 cores | 32 cores |
| Memory, as the operating system reports it (`MemTotal`) | 62 GiB (a 64 GiB server) | 125 GiB (a 128 GiB server) |
| Operating system | Ubuntu 24.04 LTS, RHEL 9 or Rocky Linux 9, kernel 5.14 or later | the same |
| OS partition (mounted at `/`) | 100 GiB | 180 GiB |
| Data partition, GPT label `officina-data` | 300 GiB, formatted and mounted at `/var/lib/officina` | 550 GiB |
| Storage partition, GPT label `officina-ceph` | 500 GiB, raw: no file system, not mounted | 1100 GiB |
| Network | 10 GbE recommended; slower links warn | 10 GbE; slower links stop `apply` |
| Data disks | NVMe recommended; other disks warn | NVMe; other disks stop `apply` |
| Time | a running, synchronised time service (chrony or systemd-timesyncd) | the same |

The `reference` profile is the hardware on which the installation time is measured: a 2 TB NVMe
disk laid out as 200 GB for the OS, 600 GB for `officina-data` and the rest (about 1.2 TB) for
`officina-ceph`. It gives about 1 TB of usable S3 storage; the `minimum` profile gives about
400 GiB.

The deployer finds the two partitions by their GPT labels, not by device names. The data
partition holds the local volumes of the platform; the storage partition is given whole to the
distributed object store.

Mount the data partition by its label, for example with this line in `/etc/fstab`:

```text
PARTLABEL=officina-data  /var/lib/officina  ext4  defaults  0  2
```

To see what the deployer will find on a server, list its block devices with their labels:

```sh
ssh <user>@<server address> lsblk -o NAME,SIZE,PARTLABEL,FSTYPE,MOUNTPOINT
```

The `officina-data` line must show a file system and the mount point `/var/lib/officina`; the
`officina-ceph` line must show neither.

### Server account

The deployer connects to every server over SSH with one account and a key pair that you create
for the lab. The account must accept that key and be allowed to run commands as root with `sudo`
without a password. Create the key pair on your machine, in the lab directory described below:

```sh
ssh-keygen -t ed25519 -N '' -C officina-deployer -f secrets/ssh-key
```

Add `secrets/ssh-key.pub` to `~/.ssh/authorized_keys` of the account on every server.

The deployer checks each server's host key against a known-hosts file that you provide, and
refuses a server whose key differs. Collect the keys, then compare their fingerprints with the
ones shown on each server's console (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` there):

```sh
ssh-keyscan -t ed25519 <first server address> <second server address> <third server address> > config/known_hosts
```

```sh
ssh-keygen -lf config/known_hosts
```

### Network and DNS

- Give the lab a DNS zone of its own, for example `lab1.example.org`, and one free address on
  the servers' network for the ingress, the address where every web tool of the lab answers.
- Create a wildcard record `*.<zone>` that resolves to the ingress address. Every tool gets a
  name under this zone, for example `harbor.<zone>`, `bao.<zone>`, `argocd.<zone>`, `s3.<zone>`
  and `api.<zone>` for the Kubernetes API.
- The machine that runs the deployer must reach every server on port 22 (SSH) and 6443
  (Kubernetes API), and the ingress address on port 443.
- The servers and the deployer machine download the pinned artefacts (container images, charts,
  packages) from their upstream registries and sites, so they need outbound HTTPS access.

From outside the lab, only ports 22, 80 (redirect to HTTPS), 443 and 6443 are reachable; the
deployer opens the ports between the servers only to the other servers.

### Certificate authority

Every web tool of the lab presents a certificate issued from a certificate authority that you
provide: an intermediate CA certificate and its private key. The CA must be valid, marked as a
CA and allowed to sign certificates. **The CA cannot be changed after the installation**, so
choose one whose validity covers the planned life of the lab.

If your organisation issues intermediate CAs, ask for one for the lab zone. Otherwise, create a
lab CA as follows: a root CA that you keep offline, and an intermediate CA for the lab.

#### Create a lab CA

Create the root CA (valid for ten years):

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out lab-root-ca.key
```

```sh
openssl req -x509 -new -key lab-root-ca.key -sha256 -days 3650 -subj "/CN=<lab name> root CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out lab-root-ca.crt
```

Create the intermediate CA of the lab (valid for five years) and sign it with the root CA:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out secrets/lab-ca.key
```

```sh
openssl req -new -key secrets/lab-ca.key -subj "/CN=<lab name> lab CA" -out lab-ca.csr
```

```sh
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > lab-ca.ext
```

```sh
openssl x509 -req -in lab-ca.csr -CA lab-root-ca.crt -CAkey lab-root-ca.key -CAcreateserial -sha256 -days 1825 -extfile lab-ca.ext -out lab-ca.crt
```

Put the intermediate certificate followed by the root certificate into the configuration
directory; the lab serves this chain:

```sh
cat lab-ca.crt lab-root-ca.crt > config/lab-ca-chain.crt
```

Move `lab-root-ca.key` to offline storage. Distribute `lab-root-ca.crt` to the browsers and
machines of the lab's users (in the operating system's trust store, or in the browser's
certificate settings); without it they see certificate warnings.

## The deployer image

The deployer is one container image, always referenced by its digest:

```text
ghcr.io/officina-sdv/officina-bootloader@sha256:<digest>
```

Take the digest from the release notes of the release you install. The image runs with any OCI
container engine (Podman, Docker, nerdctl) on your machine; the examples use rootless Podman.

### Secret files and the state directory

Restrict the two secret files to your user:

```sh
chmod 0600 secrets/lab-ca.key secrets/ssh-key
```

**Drive a lab from one lab directory only.** The state directory holds the run lock: a second
run that uses the same state directory is refused, and once the cluster exists every second run
is refused wherever it starts. Before the cluster exists, a run started from another machine or
another state directory is not detected, so never start the first installation of the same lab
from two places. `plan` writes nothing on the servers; the state directory is the only place
where it writes before the cluster exists.

### The `officina-bootloader` command

Set the image you install, then define `officina-bootloader` as a shell function, for example in
your shell profile. Every command in this guide uses it, from the lab directory.

```sh
export OFFICINA_DEPLOYER_IMAGE=ghcr.io/officina-sdv/officina-bootloader@sha256:<digest>
```

```sh
officina-bootloader() {
  podman run --rm -it \
    --userns=keep-id:uid=65532,gid=65532 \
    -v "$PWD/config:/etc/officina:ro" \
    -v "$PWD/secrets:/run/secrets/officina:ro" \
    -v "$PWD/state:/var/lib/officina-bootloader" \
    --tmpfs /run/officina:rw,noexec,nosuid,size=16m \
    -e OFFICINA_DEPLOYER_IMAGE="$OFFICINA_DEPLOYER_IMAGE" \
    "$OFFICINA_DEPLOYER_IMAGE" "$@"
}
```

The deployer runs as user and group `65532` inside the container. The `--userns=keep-id` option
(Podman 4.3 or later) maps your own user to it, so the container can read your secret files and write the state
directory. With Docker or another engine that runs as root, give the three directories and their
files to user and group `65532` instead. On hosts with SELinux, add `:z` to the three volume
options.

`/run/officina` is a memory-only directory: the deployer keeps its short-lived cluster
credential there, and it is gone when the container exits. The deployer never writes a key,
certificate, token or kubeconfig to the state directory.

**Start-up check.** At start, the deployer reads the image named in `OFFICINA_DEPLOYER_IMAGE`
from its registry and checks that it is the image it runs from: the same source revision and the
same deployer binary. If the variable is missing, does not name an image by digest, or names
another image, every command stops with exit status `8` and names the mismatch. The verified
digest is recorded in the output of every `plan` and `apply`.

Pull the image once before the first run:

```sh
podman pull "$OFFICINA_DEPLOYER_IMAGE"
```

## Configure the lab

Write `config/lab.yaml`. This example describes a lab of three servers; replace every value in
angle brackets:

```yaml
apiVersion: bootloader.officina-sdv.github.io/v1alpha1
kind: LabConfig
lab:
  name: <lab name>            # for example lab1
  dnsZone: <zone>             # for example lab1.example.org
ingress:
  address: <ingress address>  # the address *.<zone> resolves to
servers:
  - hostname: <first server name>
    address: <first server address>
  - hostname: <second server name>
    address: <second server address>
  - hostname: <third server name>
    address: <third server address>
certificateAuthority:
  certificate: /etc/officina/lab-ca-chain.crt
  privateKey:
    path: /run/secrets/officina/lab-ca.key
administrator:
  email: <administrator e-mail>
  name: <administrator name>
access:
  user: <server account>
  sshPrivateKey:
    path: /run/secrets/officina/ssh-key
  knownHosts: /etc/officina/known_hosts
```

The paths are the paths inside the container: the configuration directory is
`/etc/officina`, the secrets directory `/run/secrets/officina`. Secrets never appear in
`lab.yaml` itself: the CA key and the SSH key are named only by their file paths under
`/run/secrets/officina/`, and a key pasted into the file is refused.

The first three servers form the control plane, and every server joins the `platform` pool unless
you set `pool`; servers after the first three join as workers. See [Node pools](reference/node-pools.md)
for the pools and for adding, moving and removing servers later. The optional sections `git`, `evidence` and `secrets` have defaults that suit most
labs; see the [configuration reference](reference/configuration.md).

Leave out the optional section `conformance` on a lab used for work. Only a test lab, on which the
project's conformance suite runs, sets it, before its first `apply`:

```yaml
conformance:
  enabled: true
```

It adds what only the conformance scenarios use: the namespace `officina-conformance` and its S3
role, a CA issuer for one-hour test certificates, the gateway listener for
`conf-renewal.<zone>`, the OpenBao role `officina-smoke` limited to `kv/officina/smoke/`, the
conformance runner's own Keycloak client (the S3 store also accepts its tokens, so that the smoke
checks can sign stable smoke users in to the role `auditor-read`; the deployer's roles
`evidence-writer` and `export-reader` still accept only tokens issued to the deployer's client
`officina-bootloader`) and metadata-only OpenBao role,
and the matching rights
of Argo CD. A lab without it has none of these
([test lab](reference/configuration.md#test-lab)).

The value is fixed at the first installation: on an installed lab, `plan` refuses a changed
`conformance.enabled` with the apply blocker `conformance.changed` and exits with status `3`.
Switching it needs a lab reset.

## Check the lab with plan

`officina-bootloader plan` checks the configuration and the servers and lists every change that
`apply` would make. It changes nothing on the servers or in the cluster.

```sh
officina-bootloader plan --operator "<your name>"
```

Until the lab's identity provider exists, the deployer cannot sign you in, so every command
records the name you give with `--operator` together with your user inside the container, marked
as an unverified identity. The identity provider exists once stage 4 of an `apply` has confirmed
it (see [After installation](#after-installation)); from then on `--operator` is not used.

### What plan checks

`plan` works in this order and stops at the first step that fails:

1. **Configuration**: `lab.yaml` against its schema. Every wrong field is named with the reason;
   no file content is printed. Exit status `2`.
2. **Secret files**: each file named under `/run/secrets/officina/` exists, is a regular file with
   mode `0600` or narrower, and the CA key matches the CA certificate. Exit status `2`.
3. **Preflight**: read-only checks on every server, each reported with the server and the
   measured value.
4. **Infrastructure changes**: what each installation stage would create or change.
5. **GitOps changes**: on an installed lab, what the platform's GitOps applications would change.
   On a fresh lab they are listed as to be created.

The preflight results:

| Result | Checks | Stops `apply` when |
|---|---|---|
| `preflight.reachability` | each server answers over SSH with the pinned host key | a server is unreachable |
| `preflight.os` | operating system and kernel | not a supported system or kernel |
| `preflight.hardware` | cores, memory, network speed, disk type | below the minimums of the lab's profile (on `minimum`, slow network or non-NVMe disks only warn; on `reference` they stop `apply`) |
| `preflight.partitions` | OS partition size; `officina-data` size and mount; `officina-ceph` size, raw and not mounted | any rule is not met |
| `preflight.dns` | every lab host name resolves to the ingress address | a name does not resolve there |
| `preflight.ca` | the CA is valid, a CA, and allowed to sign certificates; on an installed lab, it is still the CA the lab was installed with | expired, not a CA, or changed |
| `preflight.clock` | clock offsets between the servers | an offset above 5 s (above 1 s it warns) |
| `preflight.timesync` | the time service runs and is synchronised on every server | it does not run on a server |
| `preflight.secret-files` | the secret files, as in step 2 | a file is missing, too open or does not match |

A result that stops `apply` is listed as an **apply blocker**, and `plan` exits with status `3`.
Fix the cause and run `plan` again.

### Reading the plan

The text output has this shape:

```text
plan <run id> for lab <lab name> at revision <commit>
operator: <your name> (unverified)
preflight.reachability     pass
preflight.os               pass
preflight.hardware         warn
...
  <action> <stage> <resource> (<reason>)
  <action> <application> <resource> (<reason>)
<number> change(s)
warning: <message>
apply blocker <name>: <reason>
```

Each preflight result is `pass`, `warn` or `fail`. Each change line names the action (`create`,
`update`, `delete` or `replace`), the stage or the GitOps application, the resource and the
reason. The `warning:` and `apply blocker` lines appear only when there is something to report. For scripts, `--output json`
writes the whole plan as one JSON document on standard output (the logs go to standard error):

```sh
officina-bootloader plan --operator "<your name>" --output json > plan.json
```

The document lists `preflight[]`, `infrastructure.changes[]`, `gitops.changes[]`, `drift[]`,
`changeCount`, `applyBlockers[]` and `warnings[]`, and records the verified deployer digest in
`deployerDigest`.

The first `plan` of an installation records its time in the state directory; the installation
time is measured from it.

## Install with apply

`officina-bootloader apply` runs the same plan first and refuses to start if it lists an apply
blocker. It then installs the lab in stages, and makes only the changes that the plan lists:

![plan, then stages 1 to 5, then the installation record](images/install-stages.svg)

```sh
officina-bootloader apply --operator "<your name>"
```

Plan a few hours for the first installation, most of it spent downloading, scanning and signing
images. Keep the terminal open: the first installation hands over secret material on it.

### Stage 1: operating system, Kubernetes and cluster add-ons

- Prepares each server: kernel settings and modules, and a host firewall that opens the ports
  between the servers only to the other servers.
- Installs RKE2 (Kubernetes) from pinned artefacts, each checked against its SHA-256, on the
  three control-plane servers, and joins the other servers as workers.
- Installs the cluster add-ons from pinned versions: Cilium (network, network policies, the
  ingress address and the Gateway API), CoreDNS and metrics-server.
- Labels and taints each node for its pool.
- Generates the **unseal key** of the secret store in memory and writes its five **unseal-key
  shares** to the hand-over file (below) before it places the key on the servers. The secret
  store unseals itself from this key at every start, so the lab restarts without a manual step.

The deployer never copies the cluster's administrator credential. For each run it obtains a
client certificate valid for one hour, signed on the first server, and keeps it in memory.

### Stage 2: cluster infrastructure

- Installs local-path-provisioner, which provides local volumes on the data partition, and
  cert-manager.
- Creates the CA issuer from your CA certificate and key, and the shared gateway on the ingress
  address with a wildcard certificate for `*.<zone>`. Plain HTTP answers only with a redirect to
  HTTPS. Every certificate is renewed when one third of its lifetime is left.
- Issues the certificate for `api.<zone>`, which the servers present for the Kubernetes API.
- On a test lab (`conformance.enabled: true`) only, adds the gateway listener for
  `conf-renewal.<zone>`.

### Stage 3: foundation services

- On a lab that is already installed, first moves the root GitOps application to the configured
  revision and waits up to ten minutes until the admission policies of that revision are in
  place. The changes of this run are then judged by the policies that belong to them, not by
  those of the previous revision. `apply` logs `moved the root application to this run's
  revision` with both revisions. Every platform application moves with the root application,
  earlier than the rest of this stage: one that needs an image this run has not copied and
  signed yet is refused by admission, and Argo CD retries it until the image is there. If the
  policies are not in place in time, `apply` logs the warning `the admission policies of this
  run's revision are not in place yet` with the state of the application `admission`, and
  continues; a change that needs the new policies may then be refused, and the next `apply`
  tries again.
- Installs the image registry (Harbor, `harbor.<zone>`) and the secret store (OpenBao,
  `bao.<zone>`).
- Initialises the secret store and appends its five **recovery shares** to the hand-over file,
  before any other configuration. It then creates the platform's signing key inside the secret
  store, where it cannot be exported. On a test lab it also creates the role `officina-smoke`.
- Configures the registry (its projects, the daily scan of every image and the list of accepted
  vulnerabilities) as the registry's `admin`. During the first installation it uses the password
  it generated for the registry's first start. The installation ends by replacing that password
  with one nobody holds, so on a lab that is already installed the registry refuses it. `apply`
  then obtains a **one-time admin password** the way `officina-bootloader break-glass harbor`
  does, uses it for the registry configuration and the image promotion of this stage, and has it
  replaced again when the promotion ends, also when the stage fails. The password is kept in the
  deployer's memory only: it is not shown, logged, recorded or written to a file. `apply` logs
  `issued a one-time admin password for this run` and `rotated the registry admin password after
  this run's use`, and the use raises an expected break-glass alert that names the run; see
  [the deployer's own use of the registry account](guides/break-glass-and-recovery.md#the-deployers-own-use-of-the-registry-account).
  Before the password is replaced, the promotion also creates a read-only robot account for this
  run's smoke checks, `robot$officina-smoke-<run id>`: it may read the scan-all schedule, the
  settings of `officina-mirror` and `officina-integration`, and the `officina-mirror`
  repositories, artefacts, vulnerability reports, scans and signatures, and expires after one day
  (the registry's shortest lifetime). Before creating it, `apply` deletes the accounts of earlier
  runs, and a promotion that fails deletes its own; after a successful promotion the account
  stays until the next run deletes it or it expires, because the admin password is no longer held
  when the smoke checks end. Its credential stays in the run's in-memory directory and is removed
  when the command ends. If the registry refuses the account, or stage 3 did not run in this
  command, `apply` prints the warning `smoke.registry-reader` at stage 5, and `smoke.signatures`
  and `smoke.image-scan` report the registry as not available for this run.
  The lab also replaces this password on its own: every hour when it reconciles the break-glass
  alerts, with the daily rotation of the robot accounts, with a rotation of the registry's
  sign-on secret, and at the end of every synchronisation of the application `handshake`. So that
  none of them takes the one-time password away during the run:
  - `apply` **suspends the scheduled ones** (the CronJobs
    `officina-handshake-reconcile-break-glass` and `officina-handshake-rotate-robots` and the
    CronWorkflow `officina-secret-rotation`, all in `officina-handshake`) and marks each with the
    annotation `officina-sdv.github.io/suspended-by-run`. When the password is replaced at the
    end, or the stage fails or `apply` is interrupted (see [If apply stops](#if-apply-stops)), it
    resumes exactly the ones it marked; one that you had suspended yourself stays suspended. `apply` logs `suspended the lab's scheduled
    jobs` and `resumed the lab's scheduled jobs`.
  - Before it asks for the password and before it has it replaced, `apply` **waits for a job of
    the lab that replaces the same password** and is still running, up to 30 minutes, and logs
    which. If such a job does not end, `apply` stops and names it, before a password is issued.
  - If the registry refuses the one-time password during the run all the same (a
    synchronisation that ran meanwhile), `apply` logs `the one-time registry admin password was
    replaced during this run's use`, **obtains another one** and repeats the refused request,
    five times per run at most. One synchronisation replaces the password at two of its steps,
    and a retry of it once more, so five leaves room for a synchronisation with a retry. After
    that `apply` stops and says that something in the lab keeps replacing the password.
  - Each job that signs in to the registry as `admin` records its sign-in with the password's
    entry in the secret store. A lab installed with an earlier handshake image could fill that
    record (24 sign-ins), after which its jobs failed with `record the admin session: ... 400 Bad
    Request` and no one-time password could be issued. Before each of the two jobs it starts
    (the issue and the replacement), `apply` therefore checks the record with its own secret
    store role and, when it is full, **drops the oldest recorded sign-ins** so that one more
    fits, and logs how many. It changes nothing else of the entry and cannot read the password.
    The hourly reconciliation may later report a dropped sign-in of the last seven days as an
    unexpected alert; see
    [After every emergency sign-in](guides/break-glass-and-recovery.md#after-every-emergency-sign-in).
    A lab whose record has room is not touched.
  A registry that refuses once while it restarts decides nothing: the check is repeated twice,
  and a failed request for the password is tried three times. During a first installation,
  while the lab does not have its on-demand jobs yet, `apply` never takes this path and waits for
  the registry as before; if the wait ends, the error names the registry's last answer. If the
  lab's on-demand jobs cannot be read, `apply` asks three times and then stops with that error.
  The run's own certificate for the cluster lasts one hour; `apply` renews it ten minutes before
  it ends, whatever it is doing at that moment, so neither a long promotion nor the hour-long
  wait for the GitOps applications at the end leaves a later step without access.
- Copies every pinned image into the lab registry, keeping its digest, and waits for its
  vulnerability scan. An image with a critical finding that is not listed as an accepted
  exception stops `apply` with exit status `8` before the image is signed or used, naming the
  image and the finding. For a multi-platform image only the scan of its `linux/amd64` image,
  the one the servers run, counts; findings of other platforms do not stop `apply`, and an
  image without `linux/amd64` does. This check also runs on every later `apply` for images already in the
  registry. Each image that passes is signed with the platform key; from then on the cluster runs
  only signed images.
- Points the cluster add-ons of stage 1 to their signed copies in the lab registry. Every
  server pulls these copies first, so that no server has to pull while its network agent
  restarts.
- Installs External Secrets, Argo CD (`argocd.<zone>`) and the root GitOps application, which
  installs the rest of the platform from the Git repository at the configured revision. Argo CD
  has no cluster administrator rights: it may change only the kinds of object the platform's
  charts create, watches only those, may read Pods, ReplicaSets, EndpointSlices and Events to
  show their health, and reads no Secret outside its own namespace.

### Stage 4: wait for the platform

First ends any synchronisation that Argo CD still runs at another revision, for example one left
from an earlier run that retries without end, so that every application can move to the configured
revision; `apply` prints a warning `ended a sync operation at another revision` with the
application and both revisions for each one. Then it waits until the root application and every application it manages are synchronised at the
configured revision and healthy, and the distributed object store reports `HEALTH_OK`. Among them
are the workflow tools (Kueue, Argo Events and the Argo Workflows controller) and the audit
collector, which receives the audit events of the Kubernetes API, the secret store and Argo CD
and writes them to the write-once bucket `officina-audit`.

### Stage 5: smoke checks and the installation record

- Runs the smoke checks against the running lab (the same checks that
  `officina-bootloader smoke` runs) and removes their test data afterwards.
- Writes the **installation record**: the deployer image, the Git revision, the configuration's
  checksum, the operator, the timings of each stage, the platform's signing public key and the
  result of every smoke check by its name. It is stored write-once in the bucket
  `officina-evidence` under `records/<lab name>/`. `apply` prints where it went:

  ```text
  evidence record <run id> uploading records/<lab name>/<year>/<month>/<run id>.json
  evidence record <run id> stored records/<lab name>/<year>/<month>/<run id>.json
  ```

- If every smoke check passed, the lab counts as installed.

If a smoke check fails, the record is stored all the same, with the failed check, and `apply`
exits with status `5`; run `officina-bootloader smoke` after fixing the cause to see the checks
again. If the bucket cannot be reached, the record is kept under `state/pending-upload/`, the line
says `pending`, and `apply` exits with status `6`; the next `apply` that reaches the bucket stores
it, marked as uploaded late.

### The hand-over file

The first installation writes the secret store's two share sets to
`state/handover/recovery-shares-<run id>.txt` (mode `0600`) on your machine, never on a server,
and shows them once on the terminal, each set under its own heading:

- the **unseal-key shares** rebuild a lost or damaged unseal key;
- the **recovery shares** give administrative access to the secret store, for example to resume
  an interrupted first installation.

Each set has five shares, and any three of a set are enough. The sets are not interchangeable:
every prompt names the set it asks for. Give each of five custodians one share of each set. Then
move the file to offline storage and delete it from the state directory:

```sh
mv state/handover/recovery-shares-*.txt /media/officina-handover/
```

Until you do, `plan` and `apply` print this warning (their exit status does not change); `apply`
prints it again at its end, as `warning handover.present: …`:

```text
warning: hand-over file /var/lib/officina-bootloader/handover/recovery-shares-<run id>.txt is still on the state volume; move it offline and delete it
```

### Rebuild a lost unseal key

If the unseal key file is lost or damaged on the servers, for example after a disk was replaced,
rebuild it from three unseal-key shares:

```sh
officina-bootloader recover-unseal-key --operator "<your name>"
```

It asks for three **unseal-key shares** at the terminal, one per prompt, without echo; unseal-key
shares are never accepted as options or from a file, and a recovery share is refused with a message that
names its set. It places the rebuilt key on the first server, restarts the secret store there and
checks that it unseals; only then does it place the key on the other servers. If the rebuilt key
does not unseal the first server, the other servers are left unchanged and the command exits with
status `1`.

**Accepted risk:** the secret store unseals itself from the unseal key kept on each server.
Anyone who obtains a server's disk or root access on a server can read the stored secrets. Protect
the servers accordingly.

### If apply stops

`apply` stops at the first error and prints the stage and the reason. Fix the cause and run
`apply` again: it continues from the current state of the lab, and no manual clean-up is needed.
Each step checks what is already there before it acts, so finished steps are not repeated: a
server that already runs Kubernetes, an image already copied and signed, a release already
healthy or a bucket already present is left as it is.

The secret store needs care only during the first installation:

- If the run stopped right after the secret store was initialised, before its recovery shares were written
  to the hand-over file, nothing is stored in it yet. The next `apply` initialises it again and
  writes one new hand-over file; the re-initialisation is recorded in the audit log.
- If it stopped after the hand-over file was written but before the secret store was configured,
  the next `apply` uses the recovery shares from the hand-over file. If you already moved the file
  away, it asks for three **recovery shares** at the terminal; an unseal-key share typed there is
  refused with a message that names its set. The recovery shares are not shown again.

#### Interrupting apply

Press Ctrl-C once, or stop the deployer's container, to interrupt a run. The deployer receives
`SIGINT` or `SIGTERM`, prints `stopping and cleaning up`, and the running step ends with the
error `context canceled`. Before it exits, the deployer:

- on an installed lab in stage 3, has the one-time registry admin password replaced, resumes the
  scheduled jobs it suspended and removes its hand-over Secret and jobs. This starts a job in the
  lab and waits for it, which usually takes less than a minute. If a job of the lab that
  replaces the same password is running, the deployer first waits for that one, up to 30
  minutes;
- releases the run lock, so that the next command is not refused;
- keeps the record of the stopped run and its audit events.

Give it that time. A **second** Ctrl-C or signal ends the deployer at once, and so does
`SIGKILL`: a container runtime sends it when the container has not stopped within its grace
period. The default grace period of a container stop is usually a few seconds, which is too
short: set a longer one when you stop the container. A deployer that is ended this way cleans
up nothing.

#### After a run that was killed

A run that was killed (a second signal, `SIGKILL`, a host that went down) during stage 3 on an
installed lab may leave behind, in the namespace `officina-handshake`:

- the scheduled jobs that replace the registry admin password still suspended, each with the
  annotation `officina-sdv.github.io/suspended-by-run` naming the run. Until they are resumed,
  the hourly reconciliation of the break-glass alerts, the rotation of the robot accounts and
  the scheduled secret rotation do not run;
- a one-time registry admin password that was not replaced. Nobody holds it: the run that had
  it is gone;
- a hand-over Secret (label `app.kubernetes.io/component=break-glass-handover`) or a job with
  the label `officina-sdv.github.io/started-by-run`;
- the run lock, which the next command takes over once it is no longer renewed.

`officina-bootloader plan` lists this in the warning `registry-admin.interrupted` and changes
nothing. The next `officina-bootloader apply` repairs it **before its first stage**, whatever
the run does afterwards: it has the password replaced, removes the Secret and the jobs, and
resumes the scheduled jobs that carry the annotation. It logs `an earlier run was stopped while
it held a one-time password` with what it found, and what it did. If the password cannot be
replaced at that moment (for example because the registry is down), `apply` says so, resumes
the scheduled jobs all the same and goes on; a later rotation replaces the password.

To repair by hand instead, as a cluster administrator: delete the Secrets in
`officina-handshake` that carry the label `app.kubernetes.io/component=break-glass-handover`
and the jobs that carry the label `officina-sdv.github.io/started-by-run`; then, on each of the
CronJobs `officina-handshake-reconcile-break-glass` and `officina-handshake-rotate-robots` and
on the CronWorkflow `officina-secret-rotation` that carries the annotation
`officina-sdv.github.io/suspended-by-run`, set `spec.suspend` to `false` and remove the
annotation. Leave one without the annotation as it is: somebody else suspended it. The next
hourly reconciliation then replaces the registry admin password, as it does at every run.

A run that stops after stage 1 started keeps a record of the stopped run, with the stage it
reached and the reason, under `state/pending-upload/`.

## After installation

**First administrator.** The first installation creates one administrator with the e-mail of
`administrator.email` and hands over a one-time password in the hand-over file. Sign in at
`https://keycloak.<zone>/realms/officina/account/` with that e-mail and the password; you are asked
to choose a new password right away. Then move the hand-over file offline, as described above.

**Sign in to the deployer.** At the end of its health wait, after the hand-over of the first
administrator's password, stage 4 asks the identity provider for a device sign-in of the
deployer's client. When it answers, the deployer records the identity provider on its state volume
(`install-state.json`) and logs `the identity provider … signs operators in`; if it does not
answer, `apply` stops with a message that names it. The lab does not have to pass its smoke checks
first. From the next command on, every command starts with a device sign-in, and `--operator` is
not used. The deployer writes the prompt on standard error, so it also appears in the container's
log when you run the deployer detached (`podman logs <container>`):

```text
officina-bootloader: ==== operator sign-in required ====
officina-bootloader: To sign in, open https://keycloak.<zone>/realms/officina/device and enter the code ABCD-EFGH
officina-bootloader: or open https://keycloak.<zone>/realms/officina/device?user_code=ABCD-EFGH (the code is filled in)
officina-bootloader: sign in with an account that has officina-admin (officina-auditor for the read-only commands)
officina-bootloader: the deployer waits <n> minutes for the sign-in, until <time in UTC>, then stops with exit status 9
officina-bootloader: ====
```

Open the address in a browser on a machine that resolves `keycloak.<zone>` to the lab and trusts the
lab CA, sign in to realm `officina` and confirm. The prompt states how long the deployer waits: as
long as the identity provider keeps the code valid. The command goes on once you have confirmed;
without a confirmation in time it stops with exit status `9` and changes nothing. Records that
earlier runs kept pending are uploaded by the next signed-in `apply` or `destroy`. Check your
sign-in:

```sh
officina-bootloader login
```

It prints your username and your platform roles. `plan` and every command that changes the lab
need `officina-admin`; auditors use `versions`, `alerts list` and read access to the evidence
bucket.

**Give people access.** Users and their platform roles are managed in the identity provider. In
the Keycloak administration console of realm `officina`
(`https://keycloak.<zone>/admin/officina/console/`), administrators create users, or connect your
company's directory, and add each user to the groups of their platform roles (`officina-admin`,
`officina-developer`, `officina-auditor` and the others in [Platform roles](reference/roles.md)).
Only administrators may manage realm `officina`; other roles cannot open its administration. A
user without a role gets no access to any tool.

**Generated secrets.** The platform renews its generated secrets (client secrets, database
passwords, keys of the S3 store) automatically before `secrets.maxAgeDays` (default 30 days).
Sign-ins keep working during a renewal; image pulls may be retried while the image registry
restarts.

**Audit log.** Once the audit collector runs (stage 4), the audit events of the Kubernetes API, the
secret store, the image registry and Argo CD reach the write-once bucket `officina-audit`. Before
that, during the first installation, each server keeps the Kubernetes API's events in a local log
under `/var/lib/officina/audit/`. The secret store records every request on its own audit volume
from its first start, before it is initialised; it also sends each event to the audit collector
directly, and until the collector runs it keeps serving requests with the record on its audit
volume, which its sidecar forwards once the collector is there. For the direct delivery the secret
store verifies the collector's certificate with the lab CA certificate, which the deployer mounts
in its replicas.

**Changes to the secret store's replicas.** A replica of the secret store keeps the settings it
was started with: it is not restarted when its settings change. When `apply` has changed them (the
lab CA certificate above, or the audit sidecar's image during the first installation), the deployer
itself replaces the replicas at the end of stage 3, and you have nothing to do: it replaces one
replica at a time, only while the other replicas are ready, and continues only when the new replica
has unsealed and is ready, so at most one replica is down at any moment. If a new replica does not
become ready, `apply` stops with a message that names it and leaves the remaining replicas as they
are; fix the cause and run `apply` again. Until a replica is replaced, its direct delivery to the
audit collector fails and the record on its audit volume is forwarded as before.

## Verify the installation

Run the smoke checks at any time:

```sh
officina-bootloader smoke
```

and list what runs, compared with the component lock:

```sh
officina-bootloader versions
```

Every smoke check reports `pass` and `versions` reports `0 deviation(s)` on a lab in shape.

**Auditors** get temporary read access to the evidence bucket with their own sign-in, as described
in [Using the lab](user/using-the-lab.md#the-s3-store-evidence-and-artefacts), and read the
installation records under `records/<lab name>/`. Each record holds the platform's signing public
key. To check an image of the lab against it, save the key from a record you downloaded as
`record.json`:

```sh
jq -r .header.signingPublicKey record.json > platform.pub
```

and verify the image by its digest:

```sh
cosign verify --key platform.pub --insecure-ignore-tlog=true harbor.<zone>/officina-mirror/<repository>@sha256:<digest>
```

## Keep the lab in shape

Run `plan` on the installed lab whenever you want to know whether it still matches its
configuration. Once the identity provider exists, the deployer signs you in, so `--operator` is
not needed:

```sh
officina-bootloader plan
```

A lab that matches its configuration and the installed revision shows `0 change(s)`; running
`apply` on it changes nothing of the configuration. Every `apply` on an installed lab, this one
included, checks the registry's configuration with a one-time registry admin password, which is
replaced right after (see [Stage 3](#stage-3-foundation-services)). It leaves one break-glass
alert of the account `harbor/admin` that names the run as the operation `apply`, with the reason
`expected use by the deployer`. The alert closes by itself once the password is replaced, so
`officina-bootloader alerts list` does not show it afterwards. If the replacement fails, `apply`
exits with an error and the alert stays in the state `rotation-failed` until a later `apply`
succeeds in replacing the password.

### Changes made by hand

`plan` compares what it finds with the configuration and the Git revision of the latest
completed installation, read from its installation record in `officina-evidence`. If both are
unchanged, every difference was made outside the deployer, for example a Helm value changed by
hand, a deleted network policy or a setting changed on a server. Such a difference is listed
twice: as a change whose reason starts with `drift`, and in a `drift:` line (`drift[]` in the JSON
output). After a value of cert-manager was changed by hand:

```text
  update stage2 helm_release.cert_manager (drift: changed outside the deployer, reverted to the configuration)
drift: infrastructure stage2 helm_release.cert_manager
```

`apply` reverts it:

```sh
officina-bootloader apply
```

Objects that the GitOps applications own, such as the network policies of the platform
namespaces, are restored by Argo CD within minutes, without `apply`. When you changed the
configuration or moved to another revision, the differences are explained by that change and
are not reported as drift. If the installation record cannot be read, `plan` says so on standard
error and lists every difference as a change.

### Change the configuration

On an installed lab, edit `config/lab.yaml`, run `plan` to see the changes, then `apply`:

- **Administrator contact**: a new `administrator.email` or `administrator.name` is exactly one
  change, the GitOps application `handshake`. `apply` updates the first administrator's e-mail
  and name; no user, password or hand-over is created.
- **Certificate authority**: it cannot be changed on an installed lab. With other CA files `plan`
  lists the apply blocker `ca.changed` and exits with status `3`, and `apply` refuses before it
  changes anything. Restore the previous files, or export the evidence and reset the lab (see
  [Reset a lab](guides/lab-reset.md)) to install it with the new CA. Choose a CA whose validity
  covers the lab's planned use.
- **Servers**: add a server, move it to another pool or remove it by editing `servers`; `plan`
  lists the join, the label and taint change or the drain and removal. See
  [Node pools](reference/node-pools.md).
- **Conformance scenarios**: `conformance.enabled` is fixed at the first installation, as
  described under [Configure the lab](#configure-the-lab); switching it needs a
  [lab reset](guides/lab-reset.md).

## Exit statuses

| Status | Meaning | What to do |
|---|---|---|
| `0` | success | |
| `1` | internal error | read the message; run again, and report the error if it persists |
| `2` | invalid configuration, secret file or option | fix the named field, file or option |
| `3` | a preflight check failed, or the plan lists an apply blocker | fix the cause the plan names |
| `5` | a smoke check failed (the installation record holds the result) | fix the failed check, then run `officina-bootloader smoke` |
| `6` | the installation record could not be stored and is kept under `state/pending-upload/` | make the object store reachable; the next `apply` stores it |
| `7` | another run holds the run lock | wait for it to finish |
| `4` | `destroy` refused; nothing was wiped | see [Reset a lab](guides/lab-reset.md) |
| `8` | a pinned artefact is unavailable or does not match its digest, an image has an unaccepted critical finding, or the deployer image is not the one named in `OFFICINA_DEPLOYER_IMAGE` | read the named artefact or finding; check `OFFICINA_DEPLOYER_IMAGE` |
| `9` | not signed in, the platform role is missing, or `--unverified-identity` was refused | sign in with an account that has `officina-admin`; see [Emergency access](guides/break-glass-and-recovery.md#when-the-identity-provider-is-down) |

## Troubleshooting

Common preflight failures and their usual cause:

| Result | Usual cause | Fix |
|---|---|---|
| `preflight.reachability` fails | the SSH key is not authorised for the server account, or the host key differs from `config/known_hosts` | check the account and the key; collect the host keys again only if the server was reinstalled |
| `preflight.partitions` fails | a GPT label is missing, `officina-data` is not mounted at `/var/lib/officina`, or `officina-ceph` has a file system | fix the disk layout as under [Servers](#servers) |
| `preflight.dns` fails | the wildcard `*.<zone>` does not point to the ingress address | fix the DNS record and wait for its time to live |
| `preflight.ca` fails | the CA certificate expired, is not a CA, or does not match its key | create or choose another CA before the first installation |
| `preflight.clock` or `preflight.timesync` fails | the time service is stopped or the servers' clocks differ by more than 5 s | start chrony or systemd-timesyncd and let it synchronise |
| `preflight.hardware` warns | a disk is not NVMe or the network is below 10 GbE | nothing to fix; the installation is slower |

The [command reference](user/officina-bootloader.md#exit-statuses) lists every exit status of every
command.

### Keycloak startup with the upstream image

The identity chart uses the pinned upstream Keycloak image and sets
`spec.startOptimized: false`. The operator lets Keycloak build its configuration
at startup. Keep this setting for the supplied image: enabling optimized startup
requires an image that has already been built with the deployment settings.
The image digest, database secret references and gateway TLS configuration are
unchanged. Wait for Keycloak readiness before attempting the first login.
