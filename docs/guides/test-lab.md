<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Test labs on one workstation

This guide is for maintainers and contributors who run the conformance suite. A test lab uses
the profile `small` with `conformance.enabled: true`
([configuration reference](../reference/configuration.md#profile)); it is never a lab for work.
There are two levels:

- **Level 1**: three small virtual servers on one workstation. The deployer installs everything,
  from the operating system baseline to the platform, exactly as on servers. The acceptance of a
  change runs here.
- **Level 0**: the platform stages on an existing local [kind](https://kind.sigs.k8s.io/)
  cluster (`existingCluster` in the configuration). It is a fast loop for maintainers: it skips
  stage 1 on servers and every check that needs the servers, and never replaces level 1.

## The workstation

| | Level 0 | Level 1 |
|---|---|---|
| CPU | about 8 cores | at least 24 vCPU (overcommitted) |
| Memory | 32 GiB | 64 GiB for the three VMs |
| Free disk | 200 GiB | about 400 GiB (thin-provisioned images) |
| Tools | a container engine, `kind` and `losetup` | libvirt (`virsh`, `virt-install`, `qemu-img`), `curl`, `sha256sum` |

A fourth VM for the node-pool scenarios, and the throwaway VM of `conf.test-lab`, run only while
their scenarios run, with the workstation's memory overcommitted.

Both levels need a local resolver (for example dnsmasq) that resolves `*.<zone>` to the lab's
ingress address, for the workstation and for the servers or nodes.

## Level 1: three small virtual servers

### The cloud image

The servers start from the Ubuntu 24.04 LTS cloud image of a dated release directory, never of
`current/`, so that the image and its checksums cannot change under the same address. This page
uses the release **20261017**: replace `<release date>` with it. In the directory that holds the
images, download the checksums and the image (an unchanged image is not downloaded again) and
verify it:

```sh
curl -fsSLO https://cloud-images.ubuntu.com/releases/noble/release-<release date>/SHA256SUMS
curl -fsSL -z noble-server-cloudimg-amd64.img -o noble-server-cloudimg-amd64.img https://cloud-images.ubuntu.com/releases/noble/release-<release date>/noble-server-cloudimg-amd64.img
sha256sum -c --ignore-missing SHA256SUMS
```

The image is an input of the workstation, not a component of the platform, so it is not in the
component lock. The conformance runner gets its path with
`--option test-lab-image=<images directory>/noble-server-cloudimg-amd64.img`.

### The three VMs

For each VM (`<vm>`: for example `officina-lab1-node1`), create its three disks from the image:
the OS disk, the disk of `officina-data` and the disk of `officina-ceph`:

```sh
qemu-img create -f qcow2 -F qcow2 -b <images directory>/noble-server-cloudimg-amd64.img <vm>-os.qcow2 60G
qemu-img create -f qcow2 <vm>-data.qcow2 80G
qemu-img create -f qcow2 <vm>-ceph.qcow2 120G
```

Write a cloud-init file `<vm>-user-data.yaml` that sets the host name, the deployer's account and
its SSH key, and partitions the two data disks with the GPT labels the deployer looks for. For
example:

```yaml
#cloud-config
hostname: node1
users:
  - name: officina
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys:
      - ssh-ed25519 AAAA... officina-deployer
disk_setup:
  /dev/vdb: {table_type: gpt, layout: true}
  /dev/vdc: {table_type: gpt, layout: true}
runcmd:
  - [sgdisk, --change-name=1:officina-data, /dev/vdb]
  - [sgdisk, --change-name=1:officina-ceph, /dev/vdc]
  - [mkfs.xfs, -f, /dev/disk/by-partlabel/officina-data]
  - [mkdir, -p, /var/lib/officina]
  - [sh, -c, "echo '/dev/disk/by-partlabel/officina-data /var/lib/officina xfs defaults 0 2' >> /etc/fstab && mount /var/lib/officina"]
```

Create the VM with 8 vCPU and 16 GiB:

```sh
virt-install --import --name <vm> --vcpus 8 --memory 16384 --osinfo ubuntu24.04 --disk path=<vm>-os.qcow2 --disk path=<vm>-data.qcow2 --disk path=<vm>-ceph.qcow2 --network network=default --cloud-init user-data=<vm>-user-data.yaml --noautoconsole
```

When the three VMs have booted and their partitions are in place, take the snapshot `empty` of
each. Every later test starts from it; reverting it returns a VM to the state before the first
installation:

```sh
virsh snapshot-create-as <vm> empty
virsh snapshot-revert <vm> empty
```

Start and stop a VM, and delete it with its disks when the lab is no longer needed:

```sh
virsh start <vm>
virsh destroy <vm>
virsh undefine <vm> --remove-all-storage
```

### The lab configuration

The lab configuration is that of the [deployment guide](../deployment_guide.md#configure-the-lab)
with the VMs as servers, plus:

```yaml
profile: small
conformance: {enabled: true}
```

`plan` then checks the minimums of the small profile; non-NVMe disks only warn, and the link
speed of a virtual NIC is not checked. The lab file of the conformance runner is
`conformance/lab/vmlab/lab.example.yaml` in the repository, with the VM names and the snapshot.

## Level 0: an existing kind cluster

Build the conformance runner from your checkout and put it on your `PATH` as `lab-runner`, and
install `kind` from the component lock. Copy `conformance/lab/kindlab/lab.example.yaml`, adapt
its paths and create the cluster: one control plane and two workers, from the locked node image
only, with the settings of stage 1 on servers (no default container network, no kube-proxy, the
pod range `10.42.0.0/16` and the service range `10.43.0.0/16`, the API server's authentication
configuration and audit webhook) and one 40 GiB loop device per node for the object store.
The commands run as your own user, with a container engine you may use without root (for
example Docker with your user in the `docker` group):

```sh
lab-runner kind create --lab <kind lab file>
```

Attaching a loop device needs root, so the command does not do it unless it runs as root. On its
first run it creates the three sparse files in the lab file's `kind.stateDir`, prints the
`losetup` commands that attach them and stops before it creates the cluster, for example:

```text
The loop devices of the object store are not attached. Run as root, then run lab-runner kind create again:

sudo losetup --find --show /home/maintainer/officina-lab0/kind/ceph/officina-lab0-control-plane.img
sudo losetup --find --show /home/maintainer/officina-lab0/kind/ceph/officina-lab0-worker.img
sudo losetup --find --show /home/maintainer/officina-lab0/kind/ceph/officina-lab0-worker2.img
```

Run the printed commands as root, then run `lab-runner kind create` again. It finds the attached
loop devices by their files (`losetup -j`, which needs no root), creates the cluster after them,
because a node sees only the devices that exist when it starts, writes the cluster's
administrator kubeconfig to the file named in the lab file (mode `0600`) and prints the
`existingCluster` section for the lab configuration. To read the kubeconfig again:

```sh
kind get kubeconfig --name <cluster>
```

The lab configuration has no `servers` and no `access`:

```yaml
profile: small
conformance: {enabled: true}
existingCluster:
  kubeconfig: {path: /run/secrets/officina/kubeconfig}
  cephDevices:
    - {node: officina-lab0-control-plane, device: /dev/loop20}
    - {node: officina-lab0-worker, device: /dev/loop21}
    - {node: officina-lab0-worker2, device: /dev/loop22}
```

Place the kubeconfig in the lab's `secrets/` directory, where the deployer container finds it as
`/run/secrets/officina/kubeconfig`; the deployer uses it only to obtain its own one-hour
certificate through the Kubernetes CSR API.

The kind configuration requests cluster-signed kubelet serving certificates with
`serverTLSBootstrap: true`. Before applying the lab, the operator must review and approve
the pending `kubernetes.io/kubelet-serving` requests for the three expected nodes. Check
each request's authenticated requester, subject, server-auth usage and DNS/IP SANs against
that node's identity and addresses, including its InternalIP. Do not approve unrelated
requests or approve all pending requests in bulk. Renewal requests need the same review.
See Kubernetes' [signed kubelet serving certificate procedure](https://v1-36.docs.kubernetes.io/docs/tasks/administer-cluster/kubeadm/kubeadm-certs/#enabling-signed-kubelet-serving-certificates).

An existing cluster created without this setting needs the procedure's in-place update
to the `kube-system/kubelet-config` ConfigMap and each node's `/var/lib/kubelet/config.yaml`,
followed by a kubelet restart on each node and review of the resulting serving requests.
This is a separate operator action; recreating the cluster is unnecessary. Confirm that
each served certificate validates to the cluster CA and covers the node address used by
metrics-server. Keep TLS verification enabled: Ready nodes alone do not establish that
metrics-server can authenticate their kubelets.

Stage 1 waits up to 30 minutes for Cilium's policy and address-management CRDs to become
Established, the current Cilium, CoreDNS and metrics-server rollouts to become ready, and
at least three Ready nodes. Cancellation stops the wait. A failure names the pending
resource and prevents dependent stages from starting. For a metrics-server timeout,
inspect its scrape errors and the kubelet serving certificates before retrying; do not
disable certificate verification. After certificate repair, confirm both metrics-server
replicas are ready and node metrics are available before resuming installation.

Stage 1 of `apply` writes OpenBao's unseal key, as the deployer's user, into the directory that
every node mounts at `/var/lib/officina/openbao-unseal/`. On servers stage 1 gives the key to
OpenBao's user (user and group `100`, mode `0400`). Once `apply` has printed the hand-over of
the unseal-key shares, do the same on the kind nodes; the command runs as root inside a node
through the container engine and then shows the key's owner and mode on every node. Before the
key exists it changes nothing. Until it has run, OpenBao's pods cannot read the key and restart.

```sh
lab-runner kind unseal-key --lab <kind lab file>
```

Stage 3 points the cluster add-ons to their signed copies in the lab registry. On servers each
server pulls these copies over SSH first; on an existing cluster the deployer pulls them on every
node through a short-lived DaemonSet `officina-addon-prepull` in `officina-system`, waits until
every node has them (at most 15 minutes, otherwise `apply` stops and names the nodes and their
pull errors) and deletes it, so that no node has to pull while its network agent restarts.

### Test-only Git server

Argo CD reads the platform's Git repository anonymously over HTTPS, at the revision the
deployer pins, and it has no Git credential. When that repository or revision is not publicly
readable, a kind lab can serve its own checkout instead. **This server is for test labs only.**
It serves the Git directory of the checkout the command runs from, read-only and without
authentication, refuses every push, and publishes no port on the workstation. It runs as a
container on the kind network with a read-only root filesystem, as your user, with no
capabilities. Its certificate for `git.<zone>`, valid 30 days and renewed by the next run, comes
from the lab CA, which Argo CD trusts for a Git host in the lab's zone.

Add the server's address on the kind network (a free one, like the ingress address) and the lab
CA's key to the kind lab file:

```yaml
kind:
  gitServer:
    address: <git server address>
    caKey: <lab CA key file>
```

Start the server, or check that it runs:

```sh
lab-runner kind git-server --lab <kind lab file>
```

The command prints the `git.url` to set in the lab configuration,
`https://git.<zone>/officina-sdv.git`, and the record the lab resolver must answer:
`git.<zone>` to the server's address, ahead of the `*.<zone>` record. Every commit of the
checkout is served, including commits not pushed anywhere; the deployer pins its own revision.
`lab-runner kind delete` removes the server.

Delete the cluster, its loop devices and its files:

```sh
lab-runner kind delete --lab <kind lab file>
```

Without root the command deletes the cluster, prints one `sudo losetup -d /dev/loop<N>` line
per loop device that is still attached and keeps the files; run those lines as root, then run
`lab-runner kind delete` again to remove the files and the node directories.

`destroy` on such a lab exports and verifies the evidence as on servers, then leaves the cluster
to `lab-runner kind delete`.

### What runs only at level 1

At level 0 the deployer skips stage 1 on servers (operating system baseline, RKE2, the node
checks of `plan`) and the conformance runner skips every scenario that needs the servers
(`conf.preflight`, `conf.plan-readonly`, `conf.interrupted`, `conf.restart-all`,
`conf.unseal-recovery`, `conf.pools`, `conf.node-remove`, `conf.destroy-guard`,
`conf.artefact-mismatch`, `conf.evidence-unavailable`), and the parts of `smoke.cluster`,
`smoke.tls`, `smoke.signatures` and `smoke.versions` that read the servers or the static
control plane. They run at level 1.

## Run the conformance suite

The runner reads the profile from the lab configuration and refuses a lab installed with
another profile or target. It skips the checks that do not apply and lists them in the run's
record (`notApplicable`); naming one of them explicitly is refused. At level 0 it obtains its own
one-hour certificate through the CSR API with the kind kubeconfig and needs no lab driver. The
commands are those of the repository's contributor documentation: `lab-runner run --lab <lab
file> --suite conformance --deployer-image <image>`.
