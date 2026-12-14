<!--
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
-->

# Platform roles

Every person who uses an Officina SDV lab signs in through the lab's identity provider (realm
`officina` at `https://keycloak.<zone>`). What they may do is decided by the platform roles they
hold: each role is a group of the same name in the identity provider, and the groups claim of
their sign-in carries it to every tool. An administrator assigns roles by adding users to these
groups in the identity provider's administration console. A user may hold several roles; a user
without any is refused by every tool.

| Role | Intended for |
|---|---|
| `officina-admin` | Platform administrators |
| `officina-tenant-admin` | Team leads who follow the whole lab |
| `officina-integrator` | Integration engineers who publish images |
| `officina-developer` | Developers who use the lab's images |
| `officina-sim-engineer` | Simulation engineers who use the lab's images |
| `officina-viewer` | Anyone who follows the lab's state |
| `officina-auditor` | Auditors: evidence, audit records and alerts |
| `officina-ci` | Build identities, not people |

## What each role may do in each tool

| Role | Argo CD | Harbor (registry) | OpenBao (secrets) | Identity provider console | Evidence and audit buckets |
|---|---|---|---|---|---|
| `officina-admin` | administrator | system administrator | administers the platform's secrets and policies | administers users, groups and roles of realm `officina`; nothing in `master` | read (temporary credentials of `auditor-read`) |
| `officina-tenant-admin` | read only | guest on every project | none | own account | none |
| `officina-integrator` | read only | push and pull in `officina-integration` | none | own account | none |
| `officina-developer` | none | pull from `officina-mirror` | none | own account | none |
| `officina-sim-engineer` | none | pull from `officina-mirror` | none | own account | none |
| `officina-viewer` | read only | limited guest on every project | none, no secret values | own account | none |
| `officina-auditor` | read only | limited guest on every project | none, no secret values | own account | read (temporary credentials of `auditor-read`, at most one hour) |
| `officina-ci` | none | pull from `officina-mirror` with its own robot account; no web sign-in | none | none | none |
| no role | refused | refused | refused | own account | refused |

Read only means seeing every object of the tool without changing any. Argo Workflows has no web
console in this release, so no role signs in to it. The evidence and audit
buckets are write-once for everyone: no role, the administrator's included, can change or delete
a stored record before its retention ends.

## Deployer commands

Once the lab is installed, `officina-bootloader` signs its operator in and checks these roles
before it connects to a server, takes the run lock or writes anything. A refused command exits
with status `9` and is recorded as a refused audit event. See the
[command reference](../user/officina-bootloader.md).

| Command | Roles |
|---|---|
| `plan`, `apply`, `smoke`, `recover-unseal-key` | `officina-admin` |
| `break-glass harbor`, `break-glass keycloak` | `officina-admin` |
| `alerts ack` | `officina-admin`, signed in (never with `--unverified-identity`) |
| `alerts list`, `login` | `officina-admin` or `officina-auditor` |

Before the identity provider exists (until stage 4 of the first installation has confirmed it),
commands run with the operator's declared name instead, recorded as unverified.

## Emergency accounts

Two local accounts exist for when single sign-on cannot be used: the registry's `admin` and the
identity provider's `break-glass` user in realm `master`. Nobody knows their passwords. An
administrator obtains one, for a single sign-in, with `officina-bootloader break-glass`; every
sign-in with either is recorded, raises a break-glass alert and rotates the password again.

## Build identities

Each identity listed under `ci.identities` in the lab configuration gets a registry robot account
with exactly the listed project permissions, valid for 7 days and rotated before it expires. Its
secret is delivered as the registry pull Secret `harbor-robot-<name>` into the identity's
namespace; it is never a person's account and cannot sign in to a web tool. Argo CD delivers the
pull Secret at the end of each synchronisation of the `handshake` application, after the job that
creates the robot account: a pull Secret that cannot be delivered fails that synchronisation, and
each later synchronisation deletes the pull Secret and creates it again. Between the two, for the
time the jobs of that synchronisation take, the namespace has no pull Secret, and a pod that starts
then cannot pull its image until the Secret is back; if the secret store cannot be read at that
moment, the pull Secret stays missing until a later synchronisation succeeds. Running pods and
images already on a node are not affected. Until the handshake image is released, no pull Secret
is delivered.
