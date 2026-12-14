<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# `officina-bootloader` command reference

`officina-bootloader` is the deployer: one container that installs an Officina SDV lab and keeps
it in shape. This page describes the commands that this release implements. The
[deployment guide](../deployment_guide.md) explains how to get the image and how to define the
`officina-bootloader` shell function that every example below uses, from the lab directory.

| Command | What it does | Platform role once the lab is installed | Changes the lab |
|---|---|---|---|
| `plan` | Checks the configuration and the servers and lists every change | `officina-admin` | no |
| `apply` | Installs or updates the lab, then runs the smoke checks | `officina-admin` | yes |
| `smoke` | Runs the smoke checks against the running lab | `officina-admin` | test data only |
| `recover-unseal-key` | Rebuilds a lost unseal key from three unseal-key shares | `officina-admin` | yes |
| `versions` | Lists every component with its pinned version and digest, and every deviation of what runs | `officina-admin` or `officina-auditor` | no |
| `login` | Signs you in and prints your verified identity and roles | `officina-admin` or `officina-auditor` | no |
| `break-glass harbor` | Issues the image registry's emergency `admin` password, once | `officina-admin` | yes |
| `break-glass keycloak` | Issues the identity provider's emergency `break-glass` password, once | `officina-admin` | yes |
| `alerts list` | Lists the open break-glass alerts | `officina-admin` or `officina-auditor` | no |
| `alerts ack <id>` | Acknowledges an open break-glass alert | `officina-admin` | yes (alert state) |
| `destroy` | Exports the lab's records, verifies the export, then resets every server | `officina-admin` | yes (wipes the lab) |

## Who you are: sign-in and roles

Before the lab is installed (the first `apply` and every `plan` on a fresh lab), there is no
identity provider yet. Every command then needs `--operator "<your name>"`, and the run is
recorded as unverified, with your name and the operating-system user inside the container.

Once the lab is installed, every command starts with a **device sign-in** against the lab's
identity provider. The deployer prints a web address and a short code on standard error; open
the address in a browser, sign in with your platform account and confirm the code. The deployer
then checks your platform roles against the table above. A command that your roles do not allow
stops with exit status `9` before it connects to any server, takes the run lock or writes
anything, for example:

```text
plan requires the platform role officina-admin; you have officina-auditor
```

The refusal is recorded as an audit event with the result `denied`. Your sign-in token stays in
the container's memory-only `/run/officina` directory for the run, is removed when the command
ends and is gone at the latest when the container exits.

The deployer has no stored keys for the lab's S3 store. `apply` and `destroy` exchange your
sign-in token for short-lived credentials (at most one hour) of the store's evidence roles, which
only `officina-admin` may obtain. Without a sign-in, that is on the first install before the
identity provider exists, or with `--unverified-identity`, a run cannot reach the store: its
installation record and audit events stay on the state volume and the next signed-in `apply`
stores them.

## Global flags

| Flag | Meaning |
|---|---|
| `--config <path>` | The lab configuration inside the container; default `/etc/officina/lab.yaml` |
| `--operator <name>` | Your name while the identity is unverified (before the identity provider exists, or with `--unverified-identity`) |
| `--unverified-identity` | Run without the device sign-in during an outage of the identity provider; needs `--operator` and `--reason` |
| `--reason <text>` | Why the identity provider cannot be used, 10 to 500 characters; only with `--unverified-identity` |
| `--output text\|json` | `json` writes one JSON document to standard output; logs go to standard error |
| `--log-level info\|debug` | Secret values are never printed at any level |

## `plan`

`plan` checks the configuration, the secret files and the servers, and lists every change that
`apply` would make. It never writes on a server. On an installed lab its only cluster writes are
its run lock and the OpenTofu state locks, both released before it exits, and its audit events.

```sh
officina-bootloader plan
```

You see the preflight results, one line per change, the number of changes, warnings (for
example an open break-glass alert or a managed secret past its maximum age) and apply blockers.
A lab that matches its configuration shows `0 change(s)`. With apply blockers `plan` exits `3`.

On an installed lab, `plan` also lists the node pool changes of `servers` in `lab.yaml`: a new
server's join with its pool's label and taint, a pool change as its label and taint, and a
removed server as a drain followed by its removal; a join is an apply blocker
(`pools.registry-unreachable`) while the lab registry does not answer. See
[Node pools](../reference/node-pools.md).

On an installed lab, `plan` also reports **drift**: differences made outside the deployer and
GitOps. It decides them against the configuration and Git revision of the latest completed
installation, read from its installation record; when both are unchanged, a difference can only
come from a change made by hand. Each one is listed as a change whose reason starts with `drift`
and in a `drift:` line, and `apply` reverts it. `plan` only reads the installation records; it
never writes one. See
[Keep the lab in shape](../deployment_guide.md#keep-the-lab-in-shape) for an example.

```sh
officina-bootloader plan --output json > plan.json
```

writes the same plan as one JSON document, for review or for a ticket. It holds `preflight[]`,
`infrastructure.changes[]`, `gitops.changes[]`, `drift[]`, `changeCount`, `applyBlockers[]` and
`warnings[]` (each warning with a `name`, for example `handover.present` or `alert.open`, and a
`message`). `plan` needs the platform role `officina-admin`; `officina-auditor` is refused.

## `apply`

`apply` installs or updates the lab in five stages and ends with the smoke checks. The
[deployment guide](../deployment_guide.md#install-with-apply) describes each stage, the
hand-over file of the first install and what to do when `apply` stops. `apply` can always be run
again: each step checks what is already there before it acts, so a second run on an unchanged
lab changes nothing and a run after an interruption continues where the last one stopped.

`apply` runs the same plan first and refuses to start when it lists an apply blocker (exit status
`3`). It then makes only the changes that plan lists; a change the plan did not list stops the run
before it is made (exit status `1`). With `--output json` it writes the plan document of the run
with an `applied` object, whose `infrastructure[]` and `gitops[]` lists have the shape of the plan's
changes and hold the changes actually made, and an `evidence` object naming where the installation
record went.

For every installation record it handles, `apply` prints one line on standard error, in text and
JSON mode alike:

```text
evidence record <run id> uploading records/<lab name>/<year>/<month>/<run id>.json
evidence record <run id> stored records/<lab name>/<year>/<month>/<run id>.json
evidence record <run id> pending /var/lib/officina-bootloader/pending-upload/<run id>.json
evidence record <run id> stored-late records/<lab name>/<year>/<month>/<run id>.json
```

`stored` means the record is in the write-once bucket `officina-evidence`; `pending` means it is
kept on the state volume (exit status `6`, unless a smoke check failed, which decides with `5`);
`stored-late` is a record of an earlier run, uploaded now and marked as uploaded late. A run that
stops after stage 1 started still writes a record, with the outcome `aborted`, the stage it
reached, its exit status and the reason. Only `apply` and `destroy` upload pending records; `plan`,
`smoke` and `versions` never do.

## `smoke`

`smoke` runs the 16 smoke checks against the running lab and prints one verdict per check.

```sh
officina-bootloader smoke
```

Every check should report `pass`. A failed check makes `smoke` exit `5`; its details name what
failed. The checks create short-lived test users and objects, which they remove again.

## `versions`

`versions` prints the component manifest of the running lab: every component of the component
lock with its version and digest, the deployer's own image and digest, the running containers,
and every deviation of a running image from the lock (`not-by-digest`, `not-in-lock`,
`digest-mismatch`, `unsigned`). It exits `5` when there is a deviation and changes nothing; see
[Using the lab](using-the-lab.md#day-to-day-deployer-commands) for an example and
[Installed components](../reference/components.md) for the components by layer and how they are
pinned.

## `recover-unseal-key`

Rebuilds the secret store's unseal key on the servers from three of the unseal-key shares of
the hand-over file; see [Rebuild a lost unseal key](../deployment_guide.md#rebuild-a-lost-unseal-key).

## `login`

`login` signs you in and prints your verified username and platform roles, which is the quickest
way to test your sign-in. Only `officina-admin` and `officina-auditor` may use it.

```sh
officina-bootloader login
```

With `--print-token`, it prints only your access token on standard output (the sign-in address
and code still go to standard error), for tools that accept a token, such as the S3 store's
temporary credentials in [Using the lab](using-the-lab.md#the-s3-store-evidence-and-artefacts).
The token is valid for 5 minutes and is never written to disk by the deployer.

A caller without either role gets exit status `9` and, on standard error, a message that names their
username, their current roles and the two roles that are needed; no token is printed, not even
in part:

```text
login requires the platform role officina-admin or officina-auditor; you are <username> with roles: <roles, or none>
```

With `--output json` the refusal is the document
`{"error": "role-not-sufficient", "username": …, "roles": […], "requiredRoles": ["officina-admin", "officina-auditor"]}`.

## `break-glass harbor` and `break-glass keycloak`

The lab keeps two emergency accounts for when single sign-on cannot be used: the image registry's
local `admin` and the identity provider's `break-glass` user in realm `master`. Nobody knows
their passwords, the deployer included. In an emergency, an administrator asks for one:

```sh
officina-bootloader break-glass harbor
```

The deployer starts a job of the lab that sets a new random password and hands it to the
deployer through a one-time Secret, which the deployer reads and deletes at once. The deployer
then shows the password once on your terminal; it is never written to a log, a file or the audit
record. Sign in with it right away: the sign-in is recorded, raises a break-glass alert and
rotates the password again, so it works for one sign-in only.

When realm `officina` itself is broken, so that you cannot sign in to the deployer, the identity
provider's account may also be issued without the sign-in:

```sh
officina-bootloader break-glass keycloak --unverified-identity --operator "<your name>" --reason "<why the identity provider cannot be used>"
```

This is accepted only while the identity provider's check fails (see
[When the identity provider is down](#when-the-identity-provider-is-down)), and the run raises its
own alert. `break-glass harbor` always needs a signed-in administrator.

## `alerts list` and `alerts ack`

Every login with a break-glass account (the registry's `admin` and the identity provider's
`break-glass` user) and every run accepted with `--unverified-identity` raises a break-glass
alert. Alerts of an expected use close themselves once the password is rotated; unexpected ones
stay open until an administrator acknowledges them. `apply` on an installed lab uses the
registry's `admin` itself, with a one-time password nobody sees, and leaves one expected alert
that names the run; see
[the deployer's own use of the registry account](../guides/break-glass-and-recovery.md#the-deployers-own-use-of-the-registry-account).

```sh
officina-bootloader alerts list
```

prints one line per open alert: its id, time, account, state, the rotation status and, where
known, the operator and the reason. Administrators and auditors may list alerts.

```sh
officina-bootloader alerts ack <alert id>
```

closes an open alert. Only a signed-in `officina-admin` may acknowledge, never with
`--unverified-identity`, and the acknowledgement is an audit event. An alert whose password
rotation failed cannot be acknowledged away. The smoke check `smoke.audit` does not check alerts in
this release: it names its alert acknowledgement part as not delivered in this release.

## `destroy`

`destroy` resets the lab to its state before the first `apply`, after it has exported the
installation records, the conformance run records and the audit log and checked that the export
is complete:

```sh
officina-bootloader destroy --confirm-lab <lab name> --export-to <path>
```

| Option | Meaning |
|---|---|
| `--confirm-lab <lab name>` | Required; must equal `lab.name` of the configuration |
| `--export-to <path>` | Required; a directory on a mounted volume, or `s3://<bucket>/<prefix>` of another S3-compatible store |
| `--export-credentials <file>` | Required for an `s3://` target and refused otherwise; a file under `/run/secrets/officina/` with mode `0600` or narrower, holding `endpoint`, `accessKeyId` and `secretAccessKey` |

Before the export, `destroy` stores the installation records that earlier runs kept on the state
volume; it never wipes anything while a record is still pending or the export is incomplete
(exit status `4`). After the reset it deletes `install-state.json`, so that the next `plan` starts
a new installation. If the reset fails (exit status `1`), run the same command again: it reuses
the export that `install-state.json` records for the same `--export-to` while that export still
matches its manifest, and otherwise exports again. See [Reset a lab](../guides/lab-reset.md) for
the steps, the export's layout, a failed reset and how to check an export offline.

## When the identity provider is down

If the identity provider of an installed lab cannot be reached, every command exits `9`. During
such an outage an administrator may run a command without the sign-in:

```sh
officina-bootloader plan --unverified-identity --operator "<your name>" --reason "<why the identity provider cannot be used>"
```

The deployer first sends up to three device sign-in requests within 15 seconds. If one succeeds,
the option is refused with exit status `9`:

```text
--unverified-identity refused: the identity provider is available; run the command without it and sign in
```

Otherwise the run continues with a one-hour cluster certificate obtained over SSH as its only
cluster credential, every audit event of the run carries your declared name and reason, and the
run raises a `deployer/unverified-identity` alert, which a signed-in administrator acknowledges
later with `alerts ack`.

## The deployer image

Every command runs from the image named in `OFFICINA_DEPLOYER_IMAGE`, by digest, as the
[deployment guide](../deployment_guide.md#the-officina-bootloader-command) shows. At start, the
deployer checks that this image is the one it runs from (the same source revision and the same
deployer binary). If the variable is missing, does not name an image by digest, or names another
image, every command stops with exit status `8` and names the mismatch. Only `--help` works without
the check.

## Files in the state directory

The state directory is mounted at `/var/lib/officina-bootloader`. One lab is driven from one state
directory.

| File | What it is |
|---|---|
| `install-state.json` | The installation record: lab name, time of the first `plan`, when the cluster was created and when the lab counted as installed. `destroy` deletes it after the reset. |
| `run.lock` | The run lock before the cluster exists; once it exists, the lock is a Lease in the cluster. |
| `pending-upload/` | Installation records not stored yet; stored by the next `apply`, or by `destroy` before its export. |
| `audit-spool/` and `alerts-spool/` | Audit events and alerts kept while the lab could not take them; sent by a later run. |
| `handover/recovery-shares-<run id>.txt` | The one-time hand-over of the first installation: the unseal-key shares, the recovery shares and the first administrator's one-time password. |

While a hand-over file is on the state volume, `plan` and `apply` print
`warning: hand-over file <path> is still on the state volume; move it offline and delete it`.
Move it to offline storage and delete it: it is the only copy of the unseal-key shares and the recovery shares, and anyone who reads
it can rebuild the unseal key. No other credential is ever written to the state directory.

## Exit statuses

| Status | Meaning | What to do |
|---|---|---|
| `0` | Success | |
| `1` | Internal error | Read the message; run again, and report the error if it persists |
| `2` | Invalid configuration, secret file or flags | Fix the named field, file or flag |
| `3` | The environment does not meet the requirements, a server or the cluster cannot be reached, or `plan` found apply blockers | Fix the cause the message or the plan names |
| `4` | `destroy` refused: a confirmation flag is missing or does not match, a pending record could not be stored, or the export is incomplete; nothing was wiped | Correct the flags, or make the object store reachable, and run `destroy` again |
| `5` | A smoke check failed, or `versions` found a deviation | Fix the named check or deviation; run `smoke` or `versions` again |
| `6` | The evidence record could not be stored; it is kept on the state volume | Make the object store reachable; the next `apply` stores it |
| `7` | Another run holds the run lock | Wait for the other run to finish |
| `8` | A pinned artefact is unavailable or does not match, an image has an unaccepted critical finding, or the deployer image could not be verified | Read the named artefact or finding; check `OFFICINA_DEPLOYER_IMAGE` |
| `9` | Not signed in, a platform role is missing, or `--unverified-identity` was refused | Sign in with an account that has the role; use `--unverified-identity` only while the identity provider is down |
