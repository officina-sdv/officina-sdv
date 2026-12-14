<!-- SPDX-FileCopyrightText: 2026 The Officina SDV Authors

SPDX-License-Identifier: Apache-2.0 -->

# Plan samples

Inputs that `plan` collects, one directory per lab state, and the plan the planner must merge
them into. Every sample targets the Git revision `0123456789abcdef0123456789abcdef01234567`
(the `git.revision` of `conformance/testdata/charts/lab-values.yaml`).

| File | Source |
|---|---|
| `ansible-<stage>.json` | `ansible-playbook --check --diff` with the `ansible.posix.json` callback |
| `tofu-<stage>.json` | `tofu show -json <plan file>` of the stage's OpenTofu module |
| `addons.diff` | Unified diff of the rendered add-on manifests against the cluster (`kubectl diff` file names: `<group>.<version>.<Kind>.<namespace>.<name>`) |
| `root-applications.yaml` | Applications rendered from the root chart, for a lab without a cluster |
| `applications.json` | The GitOps engine's Applications with their per-resource sync status |
| `value-changes.yaml` | Configuration fields whose change alters the values of an Application |
| `expected.yaml` | The changes, drift and change count the planner must report |

Directories:

- `fresh`: servers with only an operating system; every infrastructure change is a creation and
  the GitOps layer is listed as "to be created".
- `zero-change`: an installed lab whose configuration and revision are unchanged.
- `one-change`: the same lab after a change of `administrator.email`.
- `drift`: the same lab after a release and a network policy were changed by hand.
