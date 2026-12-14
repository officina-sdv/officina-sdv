<!-- SPDX-FileCopyrightText: 2026 The Officina SDV Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Ceph readiness guard ordering fixture

This chart tests a fresh read-only guard before an isolated Argo sync mutation. It is not
included in the platform root chart. Rendering it proves manifest structure only; Argo
ordering, cache behavior and actual permission checks require a controlled cluster run.

Use a new namespace beginning `officina-readiness-order-`, a new manual-sync Application,
and a new restricted AppProject. Verify that all rendered names are absent first. The chart
creates only its own ServiceAccount, ConfigMap and Job in that namespace, and uniquely named
read-only Role/RoleBinding in `rook-ceph`. It does not modify a Ceph resource, Secret, device,
platform Application or existing policy. Never point this fixture at a production namespace.

Supply `guardImage` as the reviewed locally built handshake image by digest and
`observerConfig` as the exact desired configuration for the read-only target. Image building,
transfer, admission and deployment are operator-controlled. Retain the existing local test
image override and mirror/scan/admission route; this fixture grants no bypass. The guard
command needs no Ceph key and reads no Secret through the API.

The configuration contains `policy` (explicit Enabled, Profile=small, Conformance and
ExistingCluster flags, Store, GitRevision and ProducerDigest), `devices` (exact node/device
pairs) and `cephImage` (exact deployed image reference). Expected numeric OSD IDs are resolved
from Rook's declared Deployments against those desired nodes, then compared with the receipt.
Do not adopt the sampled OSD list as the desired topology. The JSON files in
`conformance/fixtures/ceph-readiness-order/testdata` are synthetic test data, not cluster configuration.

Fixture prerequisites are PreSync wave -2. The fresh guard is PreSync wave -1 with no retries.
Only a successful guard permits the ordinary Sync-wave-0 `after-ceph-guard` ConfigMap. The
sentinel's `marker` is a different value for each trial. Preserve the previous sentinel and
all raw Job/Application status when a trial fails; a failed or skipped hook is not a pass.
Do not use selective resource sync, which does not exercise the complete hook sequence.

Run these trials through the same pinned Argo version as the platform:

1. With no qualifying receipt, manually sync. The guard must fail and the sentinel must not
   be created. This also exercises first-install creation of the guard's own prerequisites.
2. After the separately reviewed producer has emitted a fresh exact-target receipt, sync
   with a new marker. The guard must report readiness and visible warning names before the
   sentinel changes. Record Job start/completion and Application operation events.
3. Stop only the fixture-owned producer, retain its last receipt, and wait past the receipt's
   acceptance window. Sync a different marker, even if cached health still appears Healthy.
   The fresh guard must fail and the previous sentinel must remain unchanged.
4. Resume only that producer and repeat with fresh evidence. Then configure the guard with
   a different expected image or desired node in this fixture's values. Sync must fail with
   no sentinel change. Restore only fixture values after recording the refusal.

Do not stop an existing shared producer or edit a shared receipt to manufacture a test case.
If a fixture-owned producer is unavailable, the expiry/recovery trials remain unexecuted.
This fixture does not establish that every platform mutation is guarded, or that the final
CephCluster Lua health policy matches the Go guard. Those remain separate integration checks.

RBAC grants named CephCluster and CephObjectStore reads, plus namespace-wide Deployment
listing. The client's label selector and limit are not an RBAC boundary. Remove only the
fixture Application and its exact rendered objects after collecting evidence. Check for
remaining fixture RoleBindings and Jobs; leave all storage and shared platform objects intact.
