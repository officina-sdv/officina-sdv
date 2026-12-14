<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Using the lab

This page is for the people who work on an installed Officina SDV lab: administrators, engineers
and auditors. It shows how to sign in, what each platform role may do, how to reach each tool,
and the deployer commands an administrator uses day to day. Every example uses the lab's DNS zone
in place of `<zone>`, for example `harbor.lab1.example.org` for `harbor.<zone>`.

For a first hands-on session, follow the [first image example](example-first-workflow.md)
after this page. The deployer's commands are described in the
[command reference](officina-bootloader.md).

## Signing in

The lab has one sign-in for every tool: its identity provider, at `https://keycloak.<zone>`, realm
`officina`. A tool that you open in the browser sends you there; once signed in, the next tool
opens without asking again. There are no local accounts in the tools, apart from two emergency
(break-glass) accounts that only administrators obtain, one use at a time, with
[`officina-bootloader break-glass`](officina-bootloader.md#break-glass-harbor-and-break-glass-keycloak).

### The first administrator

The install creates one administrator from the contact in the lab configuration. Its one-time
password is in the hand-over file of the first install, on the line `First administrator
one-time password:` (see [The hand-over file](../deployment_guide.md#the-hand-over-file)).

1. Open `https://keycloak.<zone>/realms/officina/account` and sign in with the e-mail address
   from the lab configuration and the one-time password.
2. The identity provider asks for a new password at once. Choose one; the one-time password stops
   working.
3. Sign in to each tool below with the new password.

As `officina-admin`, the first administrator creates the other users and puts each into the group
of its platform role in the identity provider's administration console,
`https://keycloak.<zone>/admin/officina/console/`.

### The deployer's device sign-in

Administrators run the deployer from their own machine. Once the lab is installed, each command
starts with a device sign-in: the deployer prints a web address and a code; open the address,
sign in and confirm the code. Test it with:

```sh
officina-bootloader login
```

You should see your username and your platform roles, for example `officina-admin`. Only
`officina-admin` and `officina-auditor` may run `login`; anyone else gets exit status `9` and a
message that names their current roles.

## Platform roles

Each user is in the identity provider group of one or more platform roles. A user with no
platform role can sign in to the identity provider but is refused by every tool. The table below
is a summary; the [platform roles reference](../reference/roles.md) lists what each role may do in
each tool and which deployer commands it may run.

| Role | For | What it may do |
|---|---|---|
| `officina-admin` | Platform administrators | Everything: the deployer commands, every tool's administration, the users and groups of realm `officina` |
| `officina-tenant-admin` | Team leads | Read the platform's state; pull from every registry project |
| `officina-integrator` | Integration engineers | Push and pull in the registry project `officina-integration`; read the platform's state |
| `officina-developer` | Developers | Pull from the registry project `officina-mirror` |
| `officina-sim-engineer` | Simulation engineers | Pull from the registry project `officina-mirror` |
| `officina-viewer` | Anyone who follows the lab | Read the platform's state; no secret values |
| `officina-auditor` | Auditors | Read the evidence and audit records, the alerts and the platform's state; nothing else |
| `officina-ci` | Build identities (no person) | Pull from `officina-mirror` with its own registry robot account; no web sign-in |

## The tools

### Harbor: images, scan results and signatures

`https://harbor.<zone>` is the lab's image registry. Choose **Login via OIDC provider** and sign
in. The project `officina-mirror` holds every platform image, signed with the platform key;
`officina-integration` is where integrators publish their own images. Each image shows its
vulnerability scan result and its signatures.

To push or pull from the command line, copy your **CLI secret** from your user profile in Harbor
(top right, **User Profile**) and log in with it:

```sh
printf '%s' "$HARBOR_CLI_SECRET" | podman login --username "<harbor username>" --password-stdin harbor.<zone>
```

The CLI secret works only for your own account and only while your account has a platform role.

### OpenBao: secrets

`https://bao.<zone>` is the lab's secret store. Choose the **OIDC** method and sign in.
Administrators manage the platform's secrets under `kv/officina/`. Other roles can sign in but
read no secret values.

> **Not configured yet.** In this release `apply` does not configure the secret store's single
> sign-on: the identity provider has the client `openbao` and its secret is stored at
> `kv/officina/sso/openbao`, but the **OIDC** method of the secret store is not set up, so the
> sign-in above is not available yet.

### The S3 store: evidence and artefacts

`https://s3.<zone>` is the lab's object store. It holds the evidence records of every install
(`officina-evidence`) and the audit records (`officina-audit`), both write-once. Auditors and
administrators read them with temporary credentials of the role `auditor-read`, obtained with
their own sign-in token:

```sh
officina-bootloader login --print-token > "$TMPDIR/officina-token"
```

```sh
aws sts assume-role-with-web-identity --endpoint-url https://s3.<zone> --role-arn arn:aws:iam:::role/auditor-read --role-session-name "<your name>" --web-identity-token "file://$TMPDIR/officina-token" --duration-seconds 3600
```

The answer holds an access key, a secret key and a session token, valid for at most one hour.
The token printed by `login` is valid for 5 minutes, so request the credentials right after it.
Put them into the usual `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`
variables, then list the evidence records of the lab:

```sh
aws s3 ls --endpoint-url https://s3.<zone> s3://officina-evidence/records/ --recursive
```

### Argo CD: the platform's state

`https://argocd.<zone>` shows how Argo CD keeps the platform in the state of its Git revision:
one application per platform component, in the order of its waves, each with its sync status
(`Synced` or `OutOfSync`) and its health. Choose **Log in via Officina SDV** and sign in.
Administrators may sync an application; `officina-tenant-admin`, `officina-integrator`,
`officina-viewer` and `officina-auditor` see every application but change nothing; other roles
are refused. There is no local Argo CD account.

From the command line, the Argo CD CLI signs in through the same browser sign-in:

```sh
argocd login argocd.<zone> --sso --grpc-web
```

```sh
argocd app list
```

lists the applications with their sync status and health. Every application should be `Synced`
and `Healthy`; `officina-bootloader plan` explains any difference.

### Argo Workflows

Argo Workflows runs the lab's workflows, among them the daily secret rotation. Its web console
is not reachable in this release.

## Day-to-day deployer commands

These commands need `officina-admin`, apart from `versions` and `alerts list`, which auditors may
run as well.

**Is the lab still as configured?** `plan` lists every difference between the lab and its
configuration and changes nothing:

```sh
officina-bootloader plan
```

A lab in shape shows `0 change(s)`. A managed secret older than its maximum age appears as one
change; the next `apply` rotates it. An open break-glass alert appears as a warning.

**Does everything still work?** `smoke` runs the 16 smoke checks:

```sh
officina-bootloader smoke
```

Every check should report `pass`. A failing check makes the command exit `5` and its details
say what failed.

**What is installed?** `versions` lists every component of the lab with its pinned version and
digest (images, charts, binaries, the deployer itself), compares what runs in the cluster with
the component lock, and lists every difference. Administrators and auditors may run it; it
changes nothing:

```sh
officina-bootloader versions
```

The last lines count the components, the running containers and the deviations; a lab in shape
shows `0 deviation(s)`. Each deviation names the running image and why it differs:
`not-by-digest` (a container started by tag), `not-in-lock` (an image the lab does not pin),
`digest-mismatch` (another digest than the pinned one) or `unsigned`. With a deviation the
command exits `5`. For a ticket or a comparison between two dates, write the manifest as JSON:

```sh
officina-bootloader versions --output json > versions.json
```

**Was a break-glass account used?** List the open alerts, and acknowledge an unexpected use once
you have checked it:

```sh
officina-bootloader alerts list
```

```sh
officina-bootloader alerts ack <alert id>
```
