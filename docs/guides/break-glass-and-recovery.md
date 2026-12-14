<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Emergency access and recovery

Single sign-on is the only everyday way into the lab. For the rare case where it cannot be used,
the lab keeps two emergency accounts, both for people only:

| Account | Where | Use it when |
|---|---|---|
| `break-glass` | the identity provider (Keycloak), realm `master` | realm `officina` is broken and nobody can sign in to repair it |
| `admin` | the image registry (Harbor) | the registry's single sign-on or its configuration is broken |

Nobody knows their passwords, the deployer included. A password is issued on request, shown once,
and works for one sign-in: every sign-in raises a break-glass alert and the password is rotated
again right after.

## Get an emergency password

As a signed-in administrator:

```sh
officina-bootloader break-glass keycloak
```

```sh
officina-bootloader break-glass harbor
```

The deployer starts a job of the lab that sets a new random password and hands it to the deployer
through a one-time Secret, which the deployer reads and deletes at once. The password is shown
once on your terminal, never in a log, a file or the audit record. Use it right away.

Two rules keep an issued password from staying valid unnoticed:

- The command issues a password only when the lab can replace it afterwards. If the lab's job
  that replaces the account's password is missing (`rotate-harbor-admin.yaml` or
  `rotate-keycloak-break-glass.yaml` in the ConfigMap `officina-handshake-jobs`), the command
  stops before it starts anything and names the missing entry. Synchronise the application
  `handshake`, then run the command again.
- If the command fails after the lab's job has set a new password, for example because the
  one-time Secret could not be read, the password was never shown. The command then has it
  replaced at once, removes the Secret and the job, and exits with the error; if the
  replacement fails too, the error names both failures. Run the command again for a new
  password.

When realm `officina` itself is broken, so that you cannot sign in to the deployer, the identity
provider's account may be issued without the sign-in:

```sh
officina-bootloader break-glass keycloak --unverified-identity --operator "<your name>" --reason "<why the identity provider cannot be used>"
```

This is accepted only while the identity provider's check fails, and the run raises its own alert
in addition to the alert of the sign-in. `break-glass harbor` always needs a signed-in
administrator.

### Use the identity provider's account

Sign in to `https://keycloak.<zone>/admin/master/console/` as `break-glass` with the password, and
repair realm `officina` (for example a broken client, a deleted group or a wrong role mapping).
Sign out when done.

### Use the registry's account

The registry's own sign-in page is not reachable from outside the cluster. Use the account through
the registry API with basic authentication, typing the password at the prompt, for example to
check that it works:

```sh
curl -u admin https://harbor.<zone>/api/v2.0/users/current
```

then make the API calls the repair needs (projects, members, robot accounts, the OIDC settings).
From inside the cluster, for example from a pod in the platform namespace, the registry's portal
is reachable with the same account.

## After every emergency sign-in

- The sign-in raises a **break-glass alert**, and the password is **rotated** again, so the value
  you were shown no longer works.
- An expected use (a sign-in within the hour after the password was issued) closes its alert
  once the rotation succeeded. Any other use stays open until an administrator acknowledges it.
- A sign-in whose record did not arrive (for example while the audit collector was down) gets its
  alert from the hourly reconciliation. For each account it reads the sign-ins since its last
  successful run, and the last seven days at most; the registry part and the identity provider
  part do this independently, so a failure of one does not hold back the other.
- The lab's own sign-ins to the registry as `admin` raise no alert: the lab records each of them
  with the password's entry in the secret store (the newest 46, seven days at most) and leaves
  them out. If the reconciliation of the registry's sign-ins fails for so long that more than 46
  such sign-ins pass, its next successful run reports the oldest of them as unexpected alerts
  rather than staying silent. Check the reconciliation's job in that case, then acknowledge them.

List the open alerts:

```sh
officina-bootloader alerts list
```

and, once you have checked what happened, acknowledge an unexpected one:

```sh
officina-bootloader alerts ack <alert id>
```

Only a signed-in `officina-admin` may acknowledge an alert, never with `--unverified-identity`, and
the acknowledgement is recorded. An alert whose password rotation failed cannot be acknowledged
away; the smoke check keeps reporting it until the rotation succeeded.

## The deployer's own use of the registry account

`officina-bootloader apply` configures the registry as its `admin`. During the first installation
it uses the password it generated for the registry's first start; the installation ends by
replacing that password with one nobody holds. Every later `apply` (a repeated run, a
configuration change or an upgrade) therefore gets the account the same way an administrator
does in an emergency, without showing the password to anybody:

- The deployer starts the same job of the lab as `officina-bootloader break-glass harbor`, reads
  the new password from the one-time Secret and deletes the Secret at once.
- The password stays in the deployer's memory. It is not shown on the terminal and is in no log,
  file, audit event or alert.
- The deployer uses it for the registry configuration and the image promotion of stage 3 only,
  then starts the lab's job that replaces the password again, also when the stage failed.
- The use raises a break-glass alert of the account `harbor/admin` marked as expected. It names
  the run, the operation `apply`, the operator of the run and the reason `expected use by the
  deployer: registry configuration and image promotion of a run after installation`. The alert
  closes by itself once the password is replaced, like any expected use. The run also records
  the audit events `deployer.registry-admin-issue` and `deployer.registry-admin-rotation`.

So after an `apply` on an installed lab, one closed alert of `harbor/admin` per run is normal. An
alert of that account that names no run of the deployer, or that is not marked as expected, is
somebody's sign-in and is handled as described above.

If the password cannot be issued, `apply` stops at once, before it changes the registry, and says
why. If the password cannot be replaced after the use, `apply` exits with an error, the alert
shows the state `rotation-failed`. (The smoke check `smoke.audit` does not check alerts in this
release: it names its alert acknowledgement part as not delivered in this release.) Run `apply` again
once the cause is fixed: it issues a new password, which makes the earlier one useless, and
replaces it at the end.

## When the identity provider is down

If the identity provider of an installed lab cannot be reached, every deployer command exits with
status `9`. During such an outage an administrator may still run commands without the device
sign-in by adding `--unverified-identity --operator "<your name>" --reason "<why>"`:

- The deployer first checks the identity provider and refuses the option while it works.
- You need the servers' SSH key: the run takes a one-hour cluster certificate from the first
  server as its only cluster credential.
- Every such run is recorded as unverified, with your name and reason, and raises an alert. An
  administrator acknowledges it with a normal sign-in once the identity provider is back; until
  then the smoke check reports it.

## Renewal of generated secrets

The platform renews its generated secrets on a schedule, each before its maximum age
(`secrets.maxAgeDays`, 30 days by default), with the secret rotation template
`officina-secret-rotation` of Argo Workflows. Sign-ins keep working during a renewal; image pulls
may be retried while the registry restarts. In this release the Argo Workflows web console is not
reachable, so a renewal of every secret at once cannot be started from outside the lab.

These generated secrets keep the value the install gave them:

- the object store's administration key, which the object store operator owns and keeps;
- the client secret of the Argo Workflows web console, which this release does not deploy;
- three internal values of the image registry: its token-signing key, the password of its internal
  database and the password its components use for the registry. The registry's other internal
  secrets are renewed, followed by a rolling restart;
- the other keys marked `rotation: none` in `charts/platform/handshake/managed-secrets.yaml`,
  each with its reason, for example the image registry's data encryption key and the certificate
  authority's key.

On a test lab, a renewal of the conformance runner's client secret also updates the Secret
`officina-conformance/officina-conformance-keycloak` that the runner reads.
