<!-- SPDX-FileCopyrightText: 2026 The Officina SDV Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# VM test lab

The conformance suite runs against a test lab of virtual machines on private
virtualisation. This page describes what the lab must provide and the lab file
that the conformance runner and its lab driver read.

## Machines

- **Three VMs**, plus an **optional fourth** for the node-pool scenarios (adding,
  moving and removing a node).
- Each VM small: **8 vCPU and 16 GiB RAM**, for the lab profile `small`
  (`profile: small` and `conformance.enabled: true` in the lab configuration).
  The [test-lab guide](../../../docs/guides/test-lab.md) creates the VMs; the
  fourth VM stays powered off except while its scenarios run.
- Operating system: **Ubuntu 24.04 LTS**, **RHEL 9** or **Rocky Linux 9**, with
  time synchronisation running (chrony or systemd-timesyncd).
- SSH access for the configured user, with passwordless `sudo`, and host keys
  pinned in a known-hosts file.

## Disks

Each VM has an OS disk of about 60 GiB (the partition at least 50 GiB) and two
data disks with a GPT partition each:

| Partition label | Size | Use |
|---|---|---|
| `officina-data` | about 80 GiB (at least 70 GiB) | file system mounted at `/var/lib/officina` |
| `officina-ceph` | about 120 GiB (at least 100 GiB) | raw and unformatted (no file system, no signatures) |

Virtual disks are not NVMe; the deployer reports this as a hardware warning,
which does not block an install.

## Network, DNS and certificates

- A **wildcard DNS record** `*.<dnsZone>` that resolves to the ingress address
  of the lab.
- A **test certificate authority** (an intermediate CA certificate and its key)
  for the lab's named endpoints.
- A **local OCI registry** reachable from the maintainer workstation and the
  VMs (`registry` in the lab file). It holds the deployer images built for test
  runs, referenced by digest.

## The "empty" snapshot

Take a snapshot of every VM **right after OS installation and disk
partitioning**, before anything else is installed. Its name is `snapshot` in
the lab file (`empty` in the example). Reverting to it gives an **empty VM
lab**, the starting point of every first-install run and of every check that is
expected to fail before the platform exists.

## Lab file

The runner takes the lab file with `run --lab <file>`. See
[`lab.example.yaml`](lab.example.yaml) for a complete example. It holds no
secret: the SSH key and the known-hosts file are named by path.

| Field | Meaning |
|---|---|
| `name`, `dnsZone` | Lab name and DNS zone, equal to `lab.name` and `lab.dnsZone` of the lab configuration |
| `target` | `servers` (the default); a lab on an existing kind cluster has a kind lab file instead (`conformance/lab/kindlab/lab.example.yaml`). The profile is that of the lab configuration |
| `config` | Path of the deployer's lab configuration for this lab |
| `registry` | Address of the local OCI registry (`host:port`) |
| `access` | `user`, `sshPrivateKey` (path) and `knownHosts` (path) for SSH to the servers |
| `servers[]` | `name` (server name of the lab configuration), `address` (optionally `address:port` for SSH), `vm` (name used by the power commands), `spare` (`true` for the optional fourth VM) |
| `snapshot` | Name of the "empty" snapshot |
| `power` | Command templates: `powerOff`, `powerOn`, `revertSnapshot`, and optionally `powerCycle` (without it, a power cycle is off then on) |

Power and snapshot commands run on the maintainer workstation as an argument
list, without a shell. Each argument is a template that may use `{{.VM}}`,
`{{.Server}}`, `{{.Address}}` and `{{.Snapshot}}`. Only the operation and the
server name are logged, never the command's arguments or output.

## Faults the lab driver injects

Over SSH, with `sudo` on the server:

- move the clock by a number of seconds (`date --set`);
- stop and start time synchronisation (`timedatectl set-ntp`);
- delete one file;
- reboot;
- list the files below given directories, for the snapshot taken before an
  install and compared after a reset;
- block and unblock outgoing traffic to a named host, on a server or on the
  deployer host. The driver adds the host's addresses to a dedicated nftables
  table, `inet officina_fault`, which holds nothing else; deleting that table
  removes every fault rule.

Through the power commands: power off, power on, power cycle and revert to a
snapshot.
