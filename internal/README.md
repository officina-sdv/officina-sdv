<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Go packages shared by the services

`internal/`

This folder holds Go packages that more than one command of the repository uses and that are
not a public API. Today it holds one package.

| Path | What it holds |
|---|---|
| `cephreadiness/` | Reads and validates the health of the lab's Ceph storage within fixed bounds, and the short-lived receipt that records a healthy observation. The deployer in [`bootloader/`](../bootloader/README.md) and `officina-handshake` in [`cmd/`](../cmd/README.md) use it |

[Isolated Ceph readiness observer](../docs/ceph-readiness-observer.md) describes what the
observer samples and when it refuses.

## Test

From the repository root:

```sh
make unit
```
