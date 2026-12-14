<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Reset a lab

`officina-bootloader destroy` returns every server of a lab to its state before the first
`apply`. Before it changes anything, it exports the lab's records (installation evidence,
conformance run records and the audit log) to a place you name, and checks that the export is
complete. A lab is never wiped without a complete export.

Reset a lab when you want to install it again from scratch, for example with another certificate
authority, with `conformance.enabled` switched, or before the servers are used for something else.

## Before you start

- You need the `officina-admin` platform role, and the lab must be reachable as for `apply`.
- Choose where the export goes:
  - a **directory** on a volume mounted into the deployer container, or
  - a bucket of **another S3-compatible store**, given as `s3://<bucket>/<prefix>`. The
    deployer reads that store's endpoint and keys from a file you mount under
    `/run/secrets/officina/`, with mode `0600`:

    ```yaml
    endpoint: https://archive.example.org
    accessKeyId: <access key>
    secretAccessKey: <secret key>
    ```

    The file's content never appears in any output, log or in the export. On a store with object
    lock, every exported object keeps its write-once retention until its original date.
- Plan for the time it takes to copy the audit log; it is usually the largest part.

## Reset the lab

Mount the export directory into the container, for example as `/export`, and run `destroy` with
the lab's name, as written in `lab.yaml`, as confirmation:

```sh
officina-bootloader destroy --confirm-lab <lab name> --export-to <path>
```

To export to another S3-compatible store instead:

```sh
officina-bootloader destroy --confirm-lab <lab name> --export-to s3://<bucket>/<prefix> --export-credentials /run/secrets/officina/<credentials file>
```

`destroy` works in this order and stops, with nothing wiped, at the first step that fails:

1. It checks the confirmation and the export target. A missing `--export-to` or a lab name that
   does not match exits with status `4`; a wrong credentials file (missing, not under
   `/run/secrets/officina/`, wider than `0600`, or given for a directory target) exits with
   status `2`.
2. It stores the installation records that earlier runs kept on the state volume, so that the
   export contains them. If one cannot be stored, it exits with status `4` and names it.
3. It exports every version of every object of the buckets `officina-evidence` and
   `officina-audit`.
4. It lists both buckets again and compares them with the export, file by file. An incomplete
   export exits with status `4` and lists what is missing or does not match.
5. It writes its own audit event into the export, because the lab's audit log is about to go.
6. It resets the servers: RKE2 (Kubernetes) is uninstalled; `/var/lib/rancher`, `/var/lib/rook`,
   the settings of stage 1 (kernel modules and parameters, host firewall) and everything below
   `/var/lib/officina`, including the local volumes and the secret store's unseal key, are
   removed; the `officina-ceph` partition is wiped so that it is again a raw partition. The
   partition table and the `officina-data` partition stay as they are.
7. It deletes `install-state.json` from the state directory, so that the next `plan` starts a new
   installation.

When it ends, `destroy` prints the name of the export and the number of object versions it holds.

`destroy` reads and writes the lab's buckets only with short-lived credentials that the object
store grants for your sign-in as `officina-admin`; it holds no stored keys. Run it with a normal
sign-in: a run accepted with `--unverified-identity` cannot reach the buckets, so it cannot
export them.

## If the reset fails

If the reset itself fails, for example because a server does not answer, `destroy` exits with
status `1` after the export was verified. Keep that export where it is: `install-state.json`
stays on the state volume and records which export was verified.

Fix the cause and run the same command again, with the same `--export-to`. The second `destroy`
first checks the earlier export offline, as `sha256sum -c` would, and also checks that the
manifest is the one that was verified. If everything still matches, it reuses that export and
goes straight to the reset, so it works even when the lab's object store is already partly gone;
it then prints `export <name> reused (manifest verified)`. If a file of the earlier export was
changed, moved or removed, it does not reuse it: it says why, and exports and verifies again from
the lab, which needs the object store; if the store cannot be read any more, it exits with
status `4` and wipes nothing. An export that `install-state.json` does not name, for example one
left at the same place by an earlier installation of a lab with the same name, is never reused.

## What the export contains

```text
officina-export-<lab name>-<run id>/
├── export.json        summary: lab, time, operator, counts per bucket and prefix, verification
├── MANIFEST.sha256    the SHA-256 of every file except itself and export.json
├── evidence/          bucket officina-evidence
│   ├── records/…      installation records
│   ├── conformance/…  conformance run records
│   └── smoke/…        smoke-check test objects
└── audit/             bucket officina-audit, and deployer-destroy.ndjson with destroy's own event
```

Each object version is a directory `<object key>/<version id>/` with the file `object`, byte for
byte, and `metadata.json` (bucket, key, version, time, size, SHA-256 and the write-once
retention). A deleted object keeps its earlier versions; the deletion itself is a directory whose
`metadata.json` says `"deleteMarker": true` and which has no `object` file.

## Check an export offline

Anyone can check an export with standard tools. In the export directory, every line of the
manifest must report `OK`:

```sh
sha256sum -c MANIFEST.sha256
```

`export.json` records when the export was verified against the lab and lists what was missing or
did not match; both lists are empty for an export that allowed the reset. It is written after the
manifest and carries the manifest's own SHA-256 as `manifestSha256`, so it is the one file the
manifest does not list. To check that the manifest itself is unchanged, compare that value with
the output of `sha256sum MANIFEST.sha256`.

## Install the lab again

The servers are now as they were before the first installation, apart from the operating system
itself. Prepare the configuration you want, then follow the
[deployment guide](../deployment_guide.md#check-the-lab-with-plan): `plan` accepts the servers as
a fresh lab and records the start of a new installation.
