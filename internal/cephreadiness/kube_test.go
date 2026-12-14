// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephreadiness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func kubeFixture(t testing.TB) (ObserverConfig, map[string][]byte) {
	p, st, _ := fixture(t)
	cfg := ObserverConfig{Policy: p, CephImage: "mirror/ceph@sha256:" + strings.Repeat("c", 64), Devices: []Device{{"node-a", "/dev/loop1"}, {"node-b", "/dev/loop1"}, {"node-c", "/dev/loop1"}}}
	cluster := map[string]any{"apiVersion": "ceph.rook.io/v1", "kind": "CephCluster", "metadata": map[string]any{"name": "rook-ceph", "namespace": "rook-ceph", "uid": st.Identity.ClusterUID, "generation": 1, "resourceVersion": "10", "annotations": map[string]any{}}, "spec": map[string]any{"cephVersion": map[string]any{"image": cfg.CephImage}, "storage": map[string]any{"useAllNodes": false, "useAllDevices": false, "nodes": []any{map[string]any{"name": "node-a", "devices": []any{map[string]any{"name": "/dev/loop1"}}}, map[string]any{"name": "node-b", "devices": []any{map[string]any{"name": "/dev/loop1"}}}, map[string]any{"name": "node-c", "devices": []any{map[string]any{"name": "/dev/loop1"}}}}}}, "status": map[string]any{"state": "Created", "phase": "Ready", "observedGeneration": 1, "ceph": map[string]any{"fsid": st.Identity.FSID, "health": "HEALTH_WARN", "details": map[string]any{"AUTH_INSECURE_KEYS_ALLOWED": map[string]any{"severity": "HEALTH_WARN", "message": "insecure keys allowed"}}}}}
	store := map[string]any{"apiVersion": "ceph.rook.io/v1", "kind": "CephObjectStore", "metadata": map[string]any{"name": "officina", "namespace": "rook-ceph", "uid": st.Identity.StoreUID, "generation": 1, "resourceVersion": "11"}, "status": map[string]any{"phase": "Ready", "observedGeneration": 1}}
	items := []any{}
	for i, d := range cfg.Devices {
		items = append(items, map[string]any{"metadata": map[string]any{"name": fmt.Sprintf("rook-ceph-osd-%d", i), "namespace": "rook-ceph", "uid": fmt.Sprintf("dep-%d", i), "generation": 1, "resourceVersion": "12", "ownerReferences": []any{map[string]any{"apiVersion": "ceph.rook.io/v1", "kind": "CephCluster", "name": "rook-ceph", "uid": st.Identity.ClusterUID, "controller": true}}}, "spec": map[string]any{"replicas": 1, "selector": map[string]any{"matchLabels": map[string]any{"app": "rook-ceph-osd", "rook_cluster": "rook-ceph", "ceph-osd-id": fmt.Sprint(i)}}, "template": map[string]any{"spec": map[string]any{"nodeSelector": map[string]any{"kubernetes.io/hostname": d.Node}, "containers": []any{map[string]any{"name": "osd", "env": []any{map[string]any{"name": "ROOK_BLOCK_PATH", "value": d.Device}, map[string]any{"name": "ROOK_OSD_ID", "value": fmt.Sprint(i)}}}}}}}, "status": map[string]any{"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1, "readyReplicas": 1, "availableReplicas": 1}})
	}
	return cfg, map[string][]byte{ClusterPath: encode(t, cluster), StorePath("officina"): encode(t, store), DeploymentsPath: encode(t, map[string]any{"metadata": map[string]any{"resourceVersion": "20"}, "items": items})}
}

type fakeAPI struct {
	data    map[string][]byte
	reads   []string
	patches [][]byte
	fail    string
	mutate  func(int)
}

func (a *fakeAPI) Get(_ context.Context, path string) ([]byte, error) {
	a.reads = append(a.reads, path)
	if a.mutate != nil {
		a.mutate(len(a.reads))
	}
	if a.fail == path {
		return nil, errors.New("private-canary")
	}
	return a.data[path], nil
}
func (a *fakeAPI) Patch(_ context.Context, path string, data []byte) error {
	if path != ClusterPath {
		return errors.New("unexpected patch")
	}
	a.patches = append(a.patches, data)
	if a.fail == "patch" {
		return errors.New("private-canary")
	}
	return nil
}

func TestKubernetesSnapshot(t *testing.T) {
	cfg, data := kubeFixture(t)
	a := &fakeAPI{data: data}
	got, err := ReadSnapshot(context.Background(), a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Policy.ExpectedOSDs, []int{0, 1, 2}) || got.State.Identity.ClusterUID != "cluster-one" {
		t.Fatalf("unexpected snapshot: %+v", got)
	}
	if len(a.reads) != 3 {
		t.Fatal(a.reads)
	}
	for _, path := range a.reads {
		if strings.Contains(path, "secrets") {
			t.Fatal("secret API access")
		}
	}
}
func TestKubernetesSnapshotRefusals(t *testing.T) {
	cases := []struct {
		name, path string
		keys       []string
		value      any
	}{
		{"cluster deleting", ClusterPath, []string{"metadata", "deletionTimestamp"}, "2026-01-01T00:00:00Z"},
		{"cluster old", ClusterPath, []string{"status", "observedGeneration"}, 0},
		{"cluster phase", ClusterPath, []string{"status", "phase"}, "Failure"},
		{"cluster state", ClusterPath, []string{"status", "state"}, "Updating"},
		{"unknown health", ClusterPath, []string{"status", "ceph", "health"}, "HEALTH_ERR"},
		{"image", ClusterPath, []string{"spec", "cephVersion", "image"}, "untrusted"},
		{"all nodes", ClusterPath, []string{"spec", "storage", "useAllNodes"}, true},
		{"missing devices", ClusterPath, []string{"spec", "storage", "nodes"}, []any{}},
		{"store old", StorePath("officina"), []string{"status", "observedGeneration"}, 0},
		{"store phase", StorePath("officina"), []string{"status", "phase"}, "Progressing"},
		{"list page", DeploymentsPath, []string{"metadata", "continue"}, "more"},
		{"no deployments", DeploymentsPath, []string{"items"}, []any{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, data := kubeFixture(t)
			data[tc.path] = edit(t, data[tc.path], tc.keys, tc.value)
			if _, err := ReadSnapshot(context.Background(), &fakeAPI{data: data}, cfg); err == nil {
				t.Fatal("accepted invalid snapshot")
			}
		})
	}
	for _, variant := range []string{"owner", "node", "duplicate node", "id", "name", "generation", "replicas", "deleting", "too many"} {
		t.Run(variant, func(t *testing.T) {
			cfg, data := kubeFixture(t)
			var list map[string]any
			if err := json.Unmarshal(data[DeploymentsPath], &list); err != nil {
				t.Fatal(err)
			}
			items := list["items"].([]any)
			d := items[0].(map[string]any)
			m := d["metadata"].(map[string]any)
			sp := d["spec"].(map[string]any)
			status := d["status"].(map[string]any)
			switch variant {
			case "owner":
				m["ownerReferences"].([]any)[0].(map[string]any)["uid"] = "other"
			case "node":
				sp["template"].(map[string]any)["spec"].(map[string]any)["nodeSelector"] = map[string]any{"kubernetes.io/hostname": "other"}
			case "duplicate node":
				items[1] = items[0]
			case "id":
				sp["selector"].(map[string]any)["matchLabels"].(map[string]any)["ceph-osd-id"] = "-1"
			case "name":
				m["name"] = "other"
			case "generation":
				status["observedGeneration"] = 0
			case "replicas":
				status["availableReplicas"] = 0
			case "deleting":
				m["deletionTimestamp"] = "now"
			case "too many":
				for len(items) <= MaxOSDs {
					items = append(items, items[0])
				}
				list["items"] = items
			}
			data[DeploymentsPath] = encode(t, list)
			if _, err := ReadSnapshot(context.Background(), &fakeAPI{data: data}, cfg); err == nil {
				t.Fatal("accepted invalid topology")
			}
		})
	}
}
func TestObservationCycle(t *testing.T) {
	cfg, data := kubeFixture(t)
	a := &fakeAPI{data: data}
	_, _, sample := fixture(t)
	cycle := Cycle{API: a, Config: cfg, Sample: func(context.Context) (Sample, error) { return sample, nil }, Now: func() time.Time { return time.Unix(1003, 0) }}
	if err := cycle.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(a.reads) != 6 || len(a.patches) != 1 {
		t.Fatalf("reads=%d patches=%d", len(a.reads), len(a.patches))
	}
	var patch []map[string]any
	if err := json.Unmarshal(a.patches[0], &patch); err != nil {
		t.Fatal(err)
	}
	if len(patch) != 3 || patch[0]["op"] != "test" || patch[0]["path"] != "/metadata/uid" || patch[1]["path"] != "/metadata/resourceVersion" || patch[2]["path"] != "/metadata/annotations" {
		t.Fatalf("unsafe patch: %s", a.patches[0])
	}
	for _, variant := range []string{"read failure", "sample failure", "changed", "expired", "patch conflict"} {
		t.Run(variant, func(t *testing.T) {
			cfg, data := kubeFixture(t)
			a := &fakeAPI{data: data}
			c := cycle
			c.API = a
			c.Config = cfg
			switch variant {
			case "read failure":
				a.fail = ClusterPath
			case "sample failure":
				c.Sample = func(context.Context) (Sample, error) { return Sample{}, errors.New("private-canary") }
			case "changed":
				a.mutate = func(n int) {
					if n == 4 {
						a.data[ClusterPath] = edit(t, a.data[ClusterPath], []string{"metadata", "resourceVersion"}, "changed")
					}
				}
			case "expired":
				c.Now = func() time.Time { return time.Unix(1100, 0) }
			case "patch conflict":
				a.fail = "patch"
			}
			err := c.Once(context.Background())
			if err == nil || strings.Contains(err.Error(), "private-canary") {
				t.Fatalf("error=%v", err)
			}
			if variant != "patch conflict" && len(a.patches) != 0 {
				t.Fatal("published on failed cycle")
			}
		})
	}
}

func TestGuardAndObserverLifecycle(t *testing.T) {
	cfg, data := kubeFixture(t)
	a := &fakeAPI{data: data}
	p, st, sample := fixture(t)
	receipt, err := Observe(p, st, sample)
	if err != nil {
		t.Fatal(err)
	}
	body, err := EncodeScalars(receipt)
	if err != nil {
		t.Fatal(err)
	}
	a.data[ClusterPath] = edit(t, a.data[ClusterPath], []string{"metadata", "annotations"}, body)
	decision, err := Guard(context.Background(), a, cfg, func() time.Time { return time.Unix(1003, 0) })
	if err != nil || len(decision.Warnings) != 1 {
		t.Fatalf("decision=%v error=%v", decision, err)
	}
	if _, err := Guard(context.Background(), a, cfg, func() time.Time { return time.Unix(1055, 0) }); err == nil {
		t.Fatal("guard accepted expired observation")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	var output strings.Builder
	cycle := Cycle{API: a, Config: cfg, Sample: func(context.Context) (Sample, error) { calls++; return Sample{}, errors.New("private-canary") }}
	err = RunObserver(ctx, cycle, &output, func(context.Context) error {
		if calls == 2 {
			cancel()
			return ctx.Err()
		}
		return nil
	})
	if err != nil || calls != 2 || len(a.patches) != 0 || strings.Contains(output.String(), "private-canary") {
		t.Fatalf("calls=%d patches=%d err=%v output=%s", calls, len(a.patches), err, output.String())
	}
}

func TestCycleIgnoresUnrelatedListRevision(t *testing.T) {
	cfg, data := kubeFixture(t)
	a := &fakeAPI{data: data}
	_, _, sample := fixture(t)
	a.mutate = func(n int) {
		if n == 6 {
			a.data[DeploymentsPath] = edit(t, a.data[DeploymentsPath], []string{"metadata", "resourceVersion"}, "unrelated-update")
		}
	}
	c := Cycle{API: a, Config: cfg, Sample: func(context.Context) (Sample, error) { return sample, nil }, Now: func() time.Time { return time.Unix(1003, 0) }}
	if err := c.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestGuardUsesClockAfterReads(t *testing.T) {
	cfg, data := kubeFixture(t)
	a := &fakeAPI{data: data}
	p, st, sample := fixture(t)
	r, err := Observe(p, st, sample)
	if err != nil {
		t.Fatal(err)
	}
	body, err := EncodeScalars(r)
	if err != nil {
		t.Fatal(err)
	}
	a.data[ClusterPath] = edit(t, a.data[ClusterPath], []string{"metadata", "annotations"}, body)
	now := time.Unix(1054, 0)
	a.mutate = func(n int) {
		if n == 3 {
			now = time.Unix(1055, 0)
		}
	}
	if _, err := Guard(context.Background(), a, cfg, func() time.Time { return now }); err == nil {
		t.Fatal("accepted receipt that expired during API reads")
	}
}

func TestFirstReceiptWithoutAnnotations(t *testing.T) {
	cfg, data := kubeFixture(t)
	data[ClusterPath] = edit(t, data[ClusterPath], []string{"metadata", "annotations"}, nil)
	a := &fakeAPI{data: data}
	_, _, sample := fixture(t)
	c := Cycle{API: a, Config: cfg, Sample: func(context.Context) (Sample, error) { return sample, nil }, Now: func() time.Time { return time.Unix(1003, 0) }}
	if err := c.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	var ops []map[string]any
	if err := json.Unmarshal(a.patches[0], &ops); err != nil {
		t.Fatal(err)
	}
	if ops[2]["path"] != "/metadata/annotations" {
		t.Fatal("first receipt did not create annotation map atomically")
	}
	if _, ok := ops[2]["value"].(map[string]any)[ScalarPrefix+"version"]; !ok {
		t.Fatal("receipt missing")
	}
}

func TestCurrentRookWarningsOverrideFreshReceipt(t *testing.T) {
	for _, details := range []any{nil, "malformed", map[string]any{}, map[string]any{"PG_DEGRADED": map[string]any{"severity": "HEALTH_WARN", "message": "degraded"}}, map[string]any{"AUTH_INSECURE_KEYS_ALLOWED": map[string]any{"severity": "HEALTH_ERR", "message": "warning"}}, map[string]any{"AUTH_INSECURE_KEYS_ALLOWED": map[string]any{"severity": "HEALTH_WARN"}}} {
		cfg, data := kubeFixture(t)
		p, st, sample := fixture(t)
		r, err := Observe(p, st, sample)
		if err != nil {
			t.Fatal(err)
		}
		body, err := EncodeScalars(r)
		if err != nil {
			t.Fatal(err)
		}
		data[ClusterPath] = edit(t, data[ClusterPath], []string{"metadata", "annotations"}, body)
		data[ClusterPath] = edit(t, data[ClusterPath], []string{"status", "ceph", "details"}, details)
		a := &fakeAPI{data: data}
		if _, err := Guard(context.Background(), a, cfg, func() time.Time { return time.Unix(1003, 0) }); err == nil {
			t.Errorf("fresh receipt masked current details: %v", details)
		}
		c := Cycle{API: a, Config: cfg, Sample: func(context.Context) (Sample, error) { return sample, nil }, Now: func() time.Time { return time.Unix(1003, 0) }}
		if err := c.Once(context.Background()); err == nil || len(a.patches) != 0 {
			t.Error("published over invalid current details")
		}
	}
}

func TestSnapshotDevicePathBinding(t *testing.T) {
	for _, env := range []any{nil, []any{}, []any{map[string]any{"name": "ROOK_BLOCK_PATH", "value": "/dev/other"}}, []any{map[string]any{"name": "ROOK_BLOCK_PATH", "value": "/dev/loop1"}, map[string]any{"name": "ROOK_BLOCK_PATH", "value": "/dev/loop1"}}} {
		cfg, data := kubeFixture(t)
		var list map[string]any
		if err := json.Unmarshal(data[DeploymentsPath], &list); err != nil {
			t.Fatal(err)
		}
		pod := list["items"].([]any)[0].(map[string]any)["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
		pod["containers"] = []any{map[string]any{"name": "osd", "env": env}}
		data[DeploymentsPath] = encode(t, list)
		if _, err := ReadSnapshot(context.Background(), &fakeAPI{data: data}, cfg); err == nil {
			t.Errorf("accepted device binding %v", env)
		}
	}
}

func TestSnapshotIgnoresListOrderingAndUnrelatedMetadata(t *testing.T) {
	cfg, data := kubeFixture(t)
	a := &fakeAPI{data: data}
	_, _, sample := fixture(t)
	a.mutate = func(n int) {
		if n == 6 {
			var list map[string]any
			if err := json.Unmarshal(a.data[DeploymentsPath], &list); err != nil {
				t.Fatal(err)
			}
			items := list["items"].([]any)
			items[0], items[2] = items[2], items[0]
			items[0].(map[string]any)["metadata"].(map[string]any)["annotations"] = map[string]any{"unrelated": "value"}
			items[0].(map[string]any)["metadata"].(map[string]any)["resourceVersion"] = "999"
			list["metadata"].(map[string]any)["resourceVersion"] = "1000"
			a.data[DeploymentsPath] = encode(t, list)
		}
	}
	c := Cycle{API: a, Config: cfg, Sample: func(context.Context) (Sample, error) { return sample, nil }, Now: func() time.Time { return time.Unix(1003, 0) }}
	if err := c.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestScalarPublisherRemovesOldOwnedKeys(t *testing.T) {
	cfg, data := kubeFixture(t)
	_, _, sample := fixture(t)
	data[ClusterPath] = edit(t, data[ClusterPath], []string{"metadata", "annotations"}, map[string]string{ScalarPrefix + "facts-checks-63-name": "obsolete", ReceiptAnnotation: "legacy", "example.test/preserve": "yes"})
	a := &fakeAPI{data: data}
	c := Cycle{API: a, Config: cfg, Sample: func(context.Context) (Sample, error) { return sample, nil }, Now: func() time.Time { return time.Unix(1003, 0) }}
	if err := c.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	var ops []map[string]any
	if err := json.Unmarshal(a.patches[0], &ops); err != nil {
		t.Fatal(err)
	}
	if len(ops) != 3 || ops[0]["path"] != "/metadata/uid" || ops[1]["path"] != "/metadata/resourceVersion" || ops[2]["path"] != "/metadata/annotations" {
		t.Fatalf("non-atomic patch: %s", a.patches[0])
	}
	annotations := ops[2]["value"].(map[string]any)
	if annotations["example.test/preserve"] != "yes" || annotations[ScalarPrefix+"facts-checks-63-name"] != nil || annotations[ReceiptAnnotation] != nil || annotations[ScalarPrefix+"version"] != "1" {
		t.Fatal("obsolete or unrelated key handling failed")
	}
}
func TestGuardRejectsLegacyReceipt(t *testing.T) {
	cfg, data := kubeFixture(t)
	p, st, s := fixture(t)
	r, err := Observe(p, st, s)
	if err != nil {
		t.Fatal(err)
	}
	body, err := Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	data[ClusterPath] = edit(t, data[ClusterPath], []string{"metadata", "annotations", ReceiptAnnotation}, string(body))
	if _, err := Guard(context.Background(), &fakeAPI{data: data}, cfg, func() time.Time { return time.Unix(1003, 0) }); err == nil {
		t.Fatal("accepted legacy JSON fallback")
	}
}
