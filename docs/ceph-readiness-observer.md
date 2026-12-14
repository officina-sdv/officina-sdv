<!-- SPDX-FileCopyrightText: 2026 The Officina SDV Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Isolated Ceph readiness observer

The observer samples Ceph using a dedicated read-only identity. It preserves Ceph's
warnings and never changes authentication, configuration, devices or replication.
Only `AUTH_INSECURE_KEYS_ALLOWED` and `AUTH_INSECURE_KEYS_CREATABLE` are eligible;
missing, malformed or additional current Rook findings refuse progression.

The lab option `poc.cephAuthWarningReadiness.enabled` defaults to false. It is valid
only with the small profile, conformance enabled and an existing cluster with
explicit node/device mappings. The existing `conformance.handshakeImage` route
supplies a locally built image by digest through the normal image checks. No
component pin or release operation is needed for that route.

The foundation inputs carry the configured Git revision, devices and locked images
to the object-store observer. The observer independently resolves OSD IDs from
Rook-owned deployments and checks the node, block path, reconciliation and availability.
It never uses the sampled OSD list as its expected membership. A collection version
or list ordering change alone does not invalidate the sample.

Each observation brackets `status` with two `osd dump` calls. It requires identical
map identity, every expected OSD up and in, every placement group active+clean, the
required object-store pools and replication size three/minimum two. A successful
observation publishes one closed set of scalar annotations under
`officina-sdv.github.io/cr-`. Publication tests the cluster UID and resource version,
removes obsolete receipt keys, and preserves unrelated annotations. There is no
legacy JSON receipt fallback and no trusted ready boolean.

The observation deadline is ten seconds. A cycle waits fifteen seconds after
completion before starting another. Failed cycles never refresh an old receipt.
Consumers refuse age 55 seconds or greater from sample start, future completion,
identity mismatch and malformed or unknown receipt fields. Numeric transport values
are nonnegative signed 32-bit integers; timestamps beyond that envelope are refused.
These are engineering bounds, not measured deployment performance guarantees.

The observer runs as UID 65532 with a read-only root filesystem. Its Ceph permission
is limited to `status` and `osd dump`. Kubernetes permissions are get/patch on the
named CephCluster, get on the named object store and namespace-wide Deployment list.
It has no Secret API permission. Named-resource RBAC does not limit which fields a
patch can change. The monitor ingress rule selects only the observer app label and
monitor destination pods on TCP 3300. Existing namespace egress policies still apply;
the dedicated ingress rule does not establish narrowly restricted effective egress.

When explicitly enabled, the foundation installs the restricted Lua health policy
and the CephClient watch/reconciliation entry. Default Lua library permissions stay
unchanged. Desired policy annotations bind the configured devices, Git revision and
producer image. Only receipt annotations on the named CephCluster are excluded from
GitOps differences and preserved during reconciliation; desired metadata remains managed.
The health message lists the current accepted warning names.

The observer reads its configuration once, when it starts. Its pod template carries
the SHA-256 of that configuration, so a new Git revision or any other policy change
replaces the observer (one at a time, `Recreate`) in the same sync that moves the
cluster's desired policy annotation. The configuration, the observer and the
CephCluster are all in wave zero of the object-store Application, so the cluster's
health never waits for a workload of a later wave. Until the new observer has
published its first observation the cluster reports Degraded and the guards refuse:
an observation for the previous policy is never accepted. The Application's sync
retries (ten attempts, 30 seconds doubling up to 10 minutes) cover that interval;
each attempt deletes the previous guard Job and creates a new one. If the retries
are exhausted, start a sync of the Application once the cause is resolved.

A single `observation unavailable; previous receipt is not renewed` line between
published observations is expected: a cycle is abandoned whenever the CephCluster
object changes between its two reads or before the publication (a sync, or the
storage operator's periodic status update), and the next cycle runs fifteen seconds
later. The previous receipt stays valid for less than 55 seconds, so only repeated
failures change the health result.

Argo health is a cached observation, not a freshness lease. The object-store chart
creates the observer independently in wave zero, then runs a Sync guard before its
later resources. Dependent child charts run a PreSync guard on each full sync. These
guards use release-specific names in the earlier `officina-handshake` namespace, so
they do not depend on namespaces created later by their own Applications. Each guard
has a thirty-second deadline and no retry within its Job. The guard identity can get
the named cluster and object store and list Deployments in `rook-ceph`; it cannot
write those resources or read Secrets. Deployment list permission is namespace-wide,
although the client filters and bounds the request. Selective resource sync can skip
hooks and is outside this guarded workflow.

The deployer evaluates the same receipt using fresh API reads, including immediately
before administrator handover and secret rotation. The storage handshake renews the
check before each potentially mutating HTTP request, including secret-store login.
Failure or expiry refuses the next mutation; it does not undo already completed work.
A successful check cannot make subsequent operations atomic with Ceph state changes.
Retain ordinary retry/recovery procedures and inspect the original warnings.

Source tests do not establish real Argo ordering, cache expiry, image behavior or
end-to-end readiness. The operator must qualify the built image, first installation,
child self-heal, stale receipt refusal and observer restart/rollback in the isolated
lab before relying on this opt-in. Use the existing local image delivery route;
no component pin change or external publication is implied. Field-level protection
against a compromised publisher remains separate security hardening: named-resource
RBAC restricts resource identity, not the annotation fields it can patch.
