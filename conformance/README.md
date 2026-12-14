<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# The checks

`conformance/`

This folder holds everything that checks the repository and a running lab, and the runner that
executes it.

| Checks | What they check | How to run them |
|---|---|---|
| Offline checks | The source tree: unit tests, linters, licence headers, charts, schemas, the component lock, the admission policies, the commands shown in the documentation, reproducible images, sign-off | The `make` targets below; the same ones run on every pull request |
| Smoke checks | A running lab: 16 checks, among them single sign-on, image signatures, network policies, TLS and the write-once evidence bucket | `officina-bootloader smoke`, and at the end of every `apply` |
| Conformance suite | The deployer and the lab under installation scenarios, on a test lab | See [Test labs on one workstation](../docs/guides/test-lab.md) |

| Path | What it holds |
|---|---|
| `lab/` | The runner (`go run ./conformance/lab`), with the drivers of the two kinds of test lab |
| `checks/` | The checks themselves: `ci/` (offline), `smoke/` and `conf/` (conformance) |
| `lockcheck/` | The checks of the component lock and the licences, and the tools that generate the bill of materials |
| `docs-commands.yaml` | The register of every command shown in the documentation, with the check that exercises it |
| `testdata/`, `fixtures/` | Inputs of the checks' own tests |

The checks read the deployer in [`bootloader/`](../bootloader/README.md) and the charts in
[`charts/`](../charts/README.md).

## Run the offline checks

From the repository root:

```sh
make help           # list every target
make unit           # the Go unit tests
make lint           # golangci-lint, yamllint, ansible-lint and tofu validate
make spdx           # the licence header of every tracked file
make schemas        # the public schemas and every fixture
make charts         # lint, render and validate every chart
make lockcheck      # the component lock, its SBOMs and the licence approvals
make docs-commands  # every documented command is registered
```

`make lint` and `make charts` need their tools; `make lint-tools` installs the lint tools from
the component lock. [Contributing](../docs/contributing.md#run-the-checks) says more.
