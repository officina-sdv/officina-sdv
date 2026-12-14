<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Recover a lost unseal key

The lab's secret store (OpenBao) unseals itself at every start from an **unseal key** kept on
each server. When that key file is lost or damaged on the servers, the secret store stays sealed,
and you rebuild the key from three of the five **unseal-key shares** handed over at the first
installation.

## Symptoms

- After a restart, a disk replacement or a server reinstall, the platform does not come back:
  sign-ins fail, Argo CD and the workflow tools show errors about missing secrets, and new pods
  wait for secrets that External Secrets cannot read.
- `officina-bootloader smoke` fails, and the secret store reports itself as sealed.
- The OpenBao pods in namespace `openbao` run but never become ready.

If only one server lost its key file, the secret store keeps running on the others; rebuild the
key all the same, so that every server has it again.

## What you need

- Three of the five **unseal-key shares** from the hand-over of the first installation, each
  kept by a custodian. The **recovery shares** of the same hand-over are a different set and are
  refused here: they only resume an interrupted first installation.
- The `officina-admin` platform role. While the identity provider cannot start because the
  secret store is sealed, run the command with `--unverified-identity --operator "<your name>"
  --reason "<why>"` (see the [command reference](../user/officina-bootloader.md#when-the-identity-provider-is-down)).

## Rebuild the key

```sh
officina-bootloader recover-unseal-key
```

The command asks for three unseal-key shares, one per prompt, without echo. Shares are never
accepted as options or from a file. A recovery share typed at the prompt is refused with a
message that names its set. The deployer then:

1. rebuilds the key in memory;
2. places it on the first server and restarts the secret store there;
3. checks that the secret store on that server unseals; if it does not, the other servers are left
   unchanged and the command exits with status `1`;
4. places the key on the other servers.

The run is recorded in the audit log; the unseal-key shares and the key never are.

## Check the platform

The secret store is unsealed again when its pods are ready. Then check the whole platform:

```sh
officina-bootloader smoke
```

Every check should report `pass`. Services that started while the secret store was sealed recover
on their own within minutes; a check that still fails names what to look at.

## Keep the unseal-key shares safe

Rebuilding the key does not change the unseal-key shares: the same shares still rebuild it. Return
the unseal-key shares to their custodians and store them apart from each other.
