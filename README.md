<!-- Copyright (c) 2026 The Officina SDV Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

        http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

SPDX-License-Identifier: Apache-2.0 -->

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/brand/officina-lockup-dark.svg">
    <img src="docs/images/brand/officina-lockup.svg" alt="Officina SDV" width="360">
  </picture>
</p>

# Officina SDV

Officina SDV is an open-source, on-premises software factory for the software-defined vehicle (SDV): one CI/CD pipeline on Kubernetes that takes automotive software such as Eclipse S-CORE from a pull request through build and integration, virtual ECUs, simulation (software in the loop) and hardware in the loop (HiL) to a signed release, and keeps the evidence for functional safety and cybersecurity work, for OEMs and Tier-1 suppliers.

[![ci](https://github.com/officina-sdv/officina-sdv/actions/workflows/ci.yml/badge.svg)](https://github.com/officina-sdv/officina-sdv/actions/workflows/ci.yml)

**Status in one line:** the lab platform (the installer `officina-bootloader`, Kubernetes, the foundation and platform services, the smoke checks and the documentation) is what exists today; the pipeline from pull request through simulation and hardware in the loop is the target and is planned. See [Project status](#project-status).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/officina-sdv/.github/main/diagrams/pull-request-flow-dark.svg">
    <img src="https://raw.githubusercontent.com/officina-sdv/.github/main/diagrams/pull-request-flow.svg" alt="The flow of one pull request: GitHub starts a job, the on-premises factory builds and tests the change in simulation and on a bench, stores the evidence and reports the result back as a pull-request check" width="860">
  </picture>
</p>

<p align="center"><em>The target flow of one pull request: GitHub holds the code and the merge decision, the heavy work runs on-premises.</em></p>

The automotive industry is converging on shared open-source vehicle software: **Eclipse S-CORE** as the middleware, **X-Verse** as the co-simulation environment. What it does not have yet is the factory around that software: the place that builds it, tests it in simulation and on real hardware, and keeps the proof that it works. Officina SDV is that factory.

## Who it is for

Today every OEM and Tier-1 that adopts S-CORE has to build the same factory on its own: the same build farm, the same test rigs, the same evidence plumbing. That is duplicated cost that differentiates no one. The platforms that make software development efficient should not be what differentiates a product. The product itself should be.

**An OEM gets**
* a toolchain that runs where licences, test benches and safety evidence have to stay: in its own data centre, next to its HiL lab;
* evidence by default: requirement → test → result → artefacts, kept in write-once storage. That is the material an assessor asks for, produced as a side effect of everyday development (planned for pipeline runs; today every installation leaves its record in write-once storage);
* a way to receive signed supplier deliveries and to exchange evidence between separate installations (planned).

**A Tier-1 gets**
* the same open-source factory as its customers, to share instead of building it again;
* tenant isolation and signed deliveries, with supplier IP protected (planned);
* a modular approach: adopt components partially and gradually, and add private mods without forking.

It uses only open APIs (Kubernetes, S3, OIDC, OCI), so it also runs on any conformant Kubernetes, in a private or public cloud. There is no mandatory commercial component and no vendor lock-in.

## What you get

| | What | Status |
|---|---|---|
| **Lab installer** | `officina-bootloader`, one deployer container: `plan`, `apply`, `smoke`, `versions`, `destroy`, `recover-unseal-key`, `break-glass`, `alerts` and `login`. It checks the servers and shows every change before it makes it | today |
| **Kubernetes and foundation services** | Kubernetes (RKE2) on three control-plane servers, Cilium networking with network policies and a shared HTTPS gateway, the image registry Harbor with vulnerability scanning, the secret store OpenBao, External Secrets, Argo CD, and Ceph block and S3 storage with write-once buckets | today |
| **Platform services** | single sign-on with Keycloak and eight platform roles across every tool, admission control that runs only signed images by digest and enforces Pod Security, Kueue, Argo Events and Argo Workflows, and an audit collector | today |
| **Proof of every installation** | 16 smoke checks and a write-once installation record at the end of every installation | today |
| **Documentation** | deployment guide, command and configuration reference, user guides, bill of materials | today |
| **Job submission** | officina-switchboard and the `officina` CLI, with a role check on every job | planned |
| **GitHub as the front door** | officina-relay: code, review and merge decisions stay on GitHub (github.com or GitHub Enterprise Server), the heavy work runs on-premises and reports back as pull-request checks | planned |
| **Build and integration of Eclipse S-CORE** | Bazel builds with remote cache and remote execution for Linux, QNX, AutoSD and EB corbos Linux targets; S-CORE virtual ECUs; ITF integration tests; docs-as-code and traceability gates; promotion of tested module combinations; signed release bundles | planned |
| **Simulation and hardware in the loop** | hosting of X-Verse co-simulation, S-CORE virtual ECUs plugged into simulated scenarios, and reservable HiL benches with time sync and CAN/SOME-IP gateways | planned |
| **Evidence store** | officina-ledger: both streams feed one write-once evidence store, so every release carries the proof of what was tested, on what, with which tools | planned |

## How it works

### The platform

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/officina-sdv/.github/main/diagrams/platform-layers-dark.svg">
    <img src="https://raw.githubusercontent.com/officina-sdv/.github/main/diagrams/platform-layers.svg" alt="The platform in five layers: entry, core, mods, infrastructure and targets" width="860">
  </picture>
</p>

<p align="center"><em>The platform in five layers: who uses it, the core that receives and runs every job, the mods for each software stack, the on-premises infrastructure, and the targets under test.</em></p>

The target architecture, built step by step (see [Project status](#project-status)):

```mermaid
flowchart LR
    dev["Developers<br/>GitHub, officina CLI, officina-lobby"]
    subgraph site["On-prem data centre"]
        subgraph core["Officina core"]
            relay["officina-relay<br/>GitHub checks"]
            sw["officina-switchboard<br/>API + role checks"]
            pb["officina-patchbay<br/>mods"]
        end
        argo["Argo Workflows + Kueue"]
        subgraph mods["Mods"]
            forge["officina-forge<br/>S-CORE build, test, release"]
            sim["Simulation<br/>X-Verse hosting, S-CORE in the loop"]
            bench["officina-bench<br/>HiL benches"]
        end
        ledger[("officina-ledger<br/>write-once evidence")]
    end
    hil["HiL lab<br/>physical ECUs"]

    dev --> relay --> sw
    dev --> sw
    pb -.-> mods
    sw --> argo --> forge & sim & bench
    bench --- hil
    forge & sim & bench --> ledger
```

*The components of the target architecture: Argo is the only workflow engine, and every mod writes to one evidence store.*

The platform runs on a reference stack of proven upstream open-source projects, all under OSI licences: RKE2, Cilium, Rook-Ceph (S3 with object lock), Harbor, OpenBao with External Secrets, Keycloak, cert-manager, Kyverno, CloudNativePG, Argo CD, Argo Workflows and Events, Kueue and Fluent Bit, with KubeVirt and Prometheus/Loki/Tempo/Grafana planned. A lab-size profile (three servers, no remote execution, no HiL) lets a team or a university evaluate Officina SDV on modest hardware.

### The lab that exists today

<p align="center">
  <img src="docs/images/lab-overview.svg" alt="The lab: users reach every tool through one gateway; the deployer installs the foundation, and GitOps installs the platform on three servers" width="860">
</p>

<p align="center"><em>The lab: one gateway for every tool, the foundation installed by the deployer, the platform installed by GitOps, on three or more servers.</em></p>

<p align="center">
  <img src="docs/images/install-stages.svg" alt="The installer's stages: plan, then stages 1 to 5, then the installation record" width="860">
</p>

<p align="center"><em>What <code>officina-bootloader apply</code> does: the plan first, five stages, then the installation record in write-once storage.</em></p>

### One pull request, with GitHub

GitHub holds the code, the review and the merge decision. Everything heavy runs on-prem: builds, virtual ECUs, simulation, HiL benches and the evidence store. GitHub starts a job and receives only the result. This is the target flow; the GitHub relay comes after the lab platform.

```mermaid
sequenceDiagram
    actor dev as Developer
    participant gh as GitHub
    box On-prem data centre
        participant runner as Runner in the cluster<br/>(officina-relay)
        participant sw as officina-switchboard
        participant argo as Argo Workflows
        participant bench as Bench PC + ECU
        participant ledger as officina-ledger
    end

    dev->>gh: open pull request
    gh->>gh: check "pending", job queued
    runner->>gh: any job for me? (outbound HTTPS)
    gh-->>runner: job for this commit
    runner->>sw: officina workflow submit --wait
    sw->>argo: role check, then start workflow
    argo->>argo: clone commit, build, unit tests
    argo->>bench: run scenario with the ECU in the loop
    bench-->>argo: verdict, logs, recordings
    argo->>ledger: requirement → test → result → artefacts
    argo-->>sw: done
    sw-->>runner: status, summary, links
    runner->>gh: check green or red
    gh-->>dev: merge allowed or blocked
```

*The target sequence of one pull request, from the first push to the merge gate.*

| Point | How it works |
|---|---|
| **No inbound connection** | By default a GitHub Actions runner inside the cluster connects out to GitHub, the way a browser does. No firewall port has to be opened. Where GitHub can reach the cluster, a webhook can start the same flow instead |
| **The runner is only a messenger** | It runs no build and no simulation. It submits the job to Officina SDV and waits. Argo is the only workflow engine; GitHub Actions does not become a second CI |
| **Code flows in** | The on-prem workflow clones the pull-request commit with a short-lived GitHub App token. No personal access tokens |
| **Data stays in** | Logs, recordings and evidence stay on-prem, in write-once storage. GitHub receives the check status, a summary and links |
| **Merge gate** | The check is required by branch protection. A red check blocks the merge |
| **Forks** | Runs from forks get no secrets and no bench, so untrusted code never reaches the hardware |
| **Code that must stay in-house** | Use GitHub Enterprise Server inside your network instead of github.com. The flow is the same |

The links in a check point into your own network. People outside it see the status and the summary on GitHub, but not the logs or the evidence.

**Security by design** is part of the target: per-user identity end to end, role checks on every job, no static keys, signed images and releases with SBOM and provenance.

## What it looks like

The installer is a command-line tool. `plan` checks the servers and lists every change before anything is installed. This is the shape of its output, as the [deployment guide](docs/deployment_guide.md#reading-the-plan) documents it:

```text
$ officina-bootloader plan --operator "<your name>"
plan <run id> for lab <lab name> at revision <commit>
operator: <your name> (unverified)
preflight.reachability     pass
preflight.os               pass
preflight.hardware         warn
...
  <action> <stage> <resource> (<reason>)
  <action> <application> <resource> (<reason>)
<number> change(s)
```

`apply` installs the lab in five stages, runs the smoke checks and says where the installation record went:

```text
$ officina-bootloader apply --operator "<your name>"
...
evidence record <run id> uploading records/<lab name>/<year>/<month>/<run id>.json
evidence record <run id> stored records/<lab name>/<year>/<month>/<run id>.json
```

On an installed lab, `plan` also reports changes made by hand, and `apply` reverts them. After a value of cert-manager was changed outside the deployer:

```text
$ officina-bootloader plan
...
  update stage2 helm_release.cert_manager (drift: changed outside the deployer, reverted to the configuration)
drift: infrastructure stage2 helm_release.cert_manager
```

A command that your platform roles do not allow stops before it connects to any server:

```text
plan requires the platform role officina-admin; you have officina-auditor
```

The lines marked `...` are left out here. The [`officina-bootloader` command reference](docs/user/officina-bootloader.md) describes every command, its output and its exit statuses. The lab's tools (Harbor, OpenBao, Argo CD) have their own web consoles behind one sign-in; [Using the lab](docs/user/using-the-lab.md) describes them.

## Project status

Officina SDV is in its early stage.

**What exists: the lab platform.** `officina-bootloader`, a single deployer container, installs a three-server on-premises lab from bare operating systems. It checks the servers, shows every change before it makes it, and installs Kubernetes and the foundation services, then hands over to Argo CD for the platform services. Every user signs in once, through Keycloak, to Argo CD, Harbor, OpenBao and the S3 store, with a role check on every deployer command. Every installation leaves a signed record in write-once storage.

The lab platform is being validated on a test lab before its first release. The [release notes of v0.1.0](docs/release-notes/v0.1.0.md) list what the release installs and its known limitations: among them, the lab is not air-gapped in this release, and the deployer image is not published yet.

**What is planned: the pipeline.** The next pieces follow the target architecture above: job submission through officina-switchboard and the `officina` CLI, the GitHub relay, the S-CORE build lanes, the bench node and X-Verse scenario hosting, with the evidence ledger behind all of them.

**First milestone.** An end-to-end demonstration on real hardware: a known defect in the cruise-control stack is shown in a closed-loop scenario, a fix is pushed as a pull request, and Officina SDV builds it, tests it on the bench, records the evidence and reports the result back on GitHub. In the planned demonstration, the runner in the cluster picks up the job within seconds. Argo runs the unit tests and builds the image, then schedules the scenario on the bench PC, the only node on the same Ethernet segment as the Raspberry Pi 5 ECU running QNX. There it starts the simulation, injects the fault and measures how the controller responds. The verdict and its evidence go to write-once storage, and the pull request gets a green or red check. A plausible but wrong fix stays red, which is the point: closed-loop validation catches what code review alone misses.

## Getting started

**Install a lab.** You prepare three servers with only an operating system, write one configuration file, `lab.yaml`, and run the deployer from your own machine. The [deployment guide](docs/deployment_guide.md) gives every step: the prerequisites, the deployer image and the `officina-bootloader` shell function that the commands below use.

```text
officina-bootloader plan --operator "<your name>"     # check the servers, list every change
officina-bootloader apply --operator "<your name>"    # install in five stages, then the smoke checks
officina-bootloader smoke                             # run the 16 smoke checks again at any time
officina-bootloader versions                          # what runs, compared with what is pinned
```

**Use it.** The [first-image walk-through](docs/user/example-first-workflow.md) takes a small S-CORE application from its repository into the lab's registry, signs it and runs it.

**Work on the code.** You need Go (the version in `go.mod`), GNU Make and Git. `make help` lists every target; `make unit`, `make lint` and `make spdx` are the checks to run before a push. See the [contribution guide](docs/contributing.md).

## Repository layout

| Folder | What it holds |
|---|---|
| [`bootloader/`](bootloader/README.md) | The deployer `officina-bootloader`: its command, the playbooks and modules of the installation stages, and its image |
| [`charts/`](charts/README.md) | The Helm charts that Argo CD installs, and the component lock that pins every version |
| [`cmd/`](cmd/README.md) | The platform's own services: `officina-handshake` and `officina-sweeper` |
| [`internal/`](internal/README.md) | Go packages shared by the services |
| [`conformance/`](conformance/README.md) | The checks: the offline checks of every pull request, the smoke checks and the conformance suite of a lab |
| [`ci/`](ci/README.md) | Scripts for image builds and releases, and the pinned requirements of the lint tools |
| [`docs/`](docs/README.md) | The documentation, by audience |

## Documentation

The [documentation index](docs/README.md) lists every page by audience. The main entry points:

* administrators: the [deployment guide](docs/deployment_guide.md), the [`officina-bootloader` command reference](docs/user/officina-bootloader.md) and the [configuration reference](docs/reference/configuration.md);
* lab users: [Using the lab](docs/user/using-the-lab.md) and [Your first workflow](docs/user/example-first-workflow.md);
* auditors: the [bill of materials](docs/bom/README.md) and the [installed components](docs/reference/components.md);
* everyone: the [release notes](docs/release-notes/v0.1.0.md).

## Taking part

Officina SDV is an open-source initiative under Apache-2.0, the same licence as Eclipse S-CORE. We are looking for OEMs, Tier-1s, tool vendors and research partners to support, sponsor and pilot it, and to shape it with us under open governance.

If your organisation builds on Eclipse S-CORE or X-Verse, Officina SDV is a chance to stop paying for the same factory twice. You can:
* **sponsor** the core team and the first milestone
* **pilot** Officina SDV in your lab, as an OEM or as a Tier-1
* **contribute** engineers, mods, test benches or hardware
* **join the steering** of the project's roadmap and governance

Where to find us:
* website: <https://officina-sdv.github.io>
* product repository: <https://github.com/officina-sdv/officina-sdv>
* to talk to us or to report a technical issue, [open an issue on GitHub](https://github.com/officina-sdv/officina-sdv/issues)
* for announcements and releases, watch this repository on GitHub
* contributions are welcome: see the [contribution guide](docs/contributing.md)
* to report a security vulnerability, follow the process in [SECURITY.md](SECURITY.md). Do not open a public issue.

## Licensing and scope

Officina SDV is open source under Apache-2.0. It does not include or distribute QNX software or licences: building and running QNX targets needs a QNX SDP licence from BlackBerry QNX.

Officina SDV produces and keeps evidence for safety and cybersecurity work. It does not by itself make a product safe or compliant: the safety argument stays with the integrator.

All product names and trademarks belong to their respective owners.
