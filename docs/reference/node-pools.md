<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Node pools

Every server of an Officina SDV lab belongs to exactly one **node pool**. The pool decides which
workloads may run on it: each node carries its pool as a label, and every pool except `platform`
also as a taint, so that only workloads that ask for the pool and tolerate it run there.

## The pools

| Pool | Label | Taint | Intended workloads |
|---|---|---|---|
| `platform` | `officina-sdv.github.io/pool=platform` | none | Platform services; in the lab also general workloads |
| `storage` | `officina-sdv.github.io/pool=storage` | `officina-sdv.github.io/pool=storage:NoSchedule` | Storage daemons |
| `build` | `officina-sdv.github.io/pool=build` | `officina-sdv.github.io/pool=build:NoSchedule` | Build jobs |
| `rbe` | `officina-sdv.github.io/pool=rbe` | `officina-sdv.github.io/pool=rbe:NoSchedule` | Remote build execution workers |
| `vecu` | `officina-sdv.github.io/pool=vecu` | `officina-sdv.github.io/pool=vecu:NoSchedule` | Virtual ECUs |
| `sim` | `officina-sdv.github.io/pool=sim` | `officina-sdv.github.io/pool=sim:NoSchedule` | Simulation |
| `rt-hil` | `officina-sdv.github.io/pool=rt-hil` | `officina-sdv.github.io/pool=rt-hil:NoSchedule` | Real-time and hardware-in-the-loop |
| `ai` | `officina-sdv.github.io/pool=ai` | `officina-sdv.github.io/pool=ai:NoSchedule` | AI workloads |

The deployer sets labels and taints; do not change them by hand. A change made by hand is
reported by `plan` and reverted by the next `apply`.

## Rules

- A lab has at least three servers, and at least three of them form the control plane. By
  default the first three servers in `lab.yaml` are the control plane; servers after them join as
  workers.
- The control-plane servers keep no control-plane taint, so in the lab they also run general
  workloads in the `platform` pool. You may put a control-plane server in another pool; it then
  carries that pool's taint like any other node.
- A server joins its pool when it joins the cluster. Moving it later changes its label and its
  taint together; nothing is reinstalled and Kubernetes is not restarted on it.
- An unknown pool name is refused by `plan` and `apply` with exit status `2` and the list of valid
  names, for example
  `servers[3].pool: unknown node pool; must be one of platform, storage, build, rbe, vecu, sim, rt-hil, ai`.

## Run a workload in a pool

A workload meant for a pool selects the pool's nodes and tolerates its taint. For the `rt-hil`
pool:

```yaml
nodeSelector:
  officina-sdv.github.io/pool: rt-hil
tolerations:
  - key: officina-sdv.github.io/pool
    operator: Equal
    value: rt-hil
    effect: NoSchedule
```

A pod with the `nodeSelector` but without the toleration stays `Pending`, and its events name the
untolerated taint. A pod without the `nodeSelector` never lands on a tainted pool node, so
general workloads stay on the `platform` nodes. Workloads in the `platform` pool need neither.

## Add a server to a pool

Prepare the new server like the others (operating system, disk layout, the deployer's SSH key
and its host key in `config/known_hosts`, see the [deployment guide](../deployment_guide.md#prerequisites)),
then add it to `servers` in `config/lab.yaml` with its pool:

```yaml
servers:
  - {hostname: node1, address: 192.0.2.11}
  - {hostname: node2, address: 192.0.2.12}
  - {hostname: node3, address: 192.0.2.13}
  - {hostname: node4, address: 192.0.2.14, pool: rt-hil}
```

The `hostname` must be the server's own host name, which is also its node name in the cluster.
Check the change, then apply it:

```sh
officina-bootloader plan
```

`plan` lists the join of the new server with its label and taint, followed by the installation
steps on it, for example:

```text
  create  stage1 node/node4 (join pool rt-hil: label officina-sdv.github.io/pool=rt-hil, taint officina-sdv.github.io/pool=rt-hil:NoSchedule)
```

The new server pulls every image from the lab registry. If the registry does not answer, `plan`
lists the apply blocker `pools.registry-unreachable` and exits with status `3`; wait until the
registry is healthy again.

```sh
officina-bootloader apply
```

`apply` installs the operating-system settings and Kubernetes on the new server and joins it to
the cluster with its pool's label and taint. Adding a server takes well under an hour.

## Move a server to another pool

Change its `pool` in `config/lab.yaml`, for example from `rt-hil` to `sim`, and run `plan`. It
lists two changes on that node, the label and the taint:

```text
  update  stage1 node/node4/label/officina-sdv.github.io/pool (pool sim: officina-sdv.github.io/pool=sim)
  update  stage1 node/node4/taint/officina-sdv.github.io/pool (pool sim: officina-sdv.github.io/pool=sim:NoSchedule)
```

`apply` changes both together. Pods already running there keep running; new pods are placed by
the new label and taint.

## Remove a server

Delete its entry from `servers` and run `plan`. A removal is listed as a drain followed by the
removal:

```text
  update  stage1 node/node4/drain (cordon and drain before the removal)
  delete  stage1 node/node4 (removed from the configuration)
```

`apply` marks the node unschedulable, evicts its pods (respecting their disruption budgets;
DaemonSet pods stay), waits until they are gone, removes the node from the cluster and stops
Kubernetes on the server. If the pods are not gone within 15 minutes, `apply` stops before the
node is removed, which leaves the node unschedulable; resolve what keeps the pods there and run
`apply` again. The server's disks are not wiped; reset the server before you use it elsewhere.

A configuration with fewer than three servers is refused with exit status `2`. On an installed
lab, `plan` and `apply` also refuse a configuration with fewer than three control-plane servers,
with exit status `3`. In both cases nothing changes.
