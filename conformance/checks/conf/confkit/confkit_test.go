// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package confkit_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

func TestParsePlan(t *testing.T) {
	p, err := confkit.ParsePlan([]byte(`{"runId":"01J","preflight":[{"name":"preflight.clock","verdict":"warn","details":{"server":"node1"}}],
"changeCount":2,"applyBlockers":[{"name":"ca.changed","reason":"certificateAuthority"}],"warnings":[{"name":"handover.present","message":"x"}],
"infrastructure":{"changes":[{}]},"gitops":{"changes":[{}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.PreflightNamed("preflight.clock").Verdict != "warn" || p.PreflightNamed("preflight.dns") != nil || !p.HasWarning("handover.present") || p.HasWarning("x") {
		t.Errorf("plan = %+v", p)
	}
	if _, err := confkit.ParsePlan([]byte("x")); err == nil {
		t.Error("invalid plan output accepted")
	}
}

func TestSmokeAndWait(t *testing.T) {
	n := 0
	c := &confkittest.Commands{Handler: func(args []string, _ string) labkit.DeployerResult {
		n++
		if n < 3 {
			return confkittest.Result(5, map[string]string{"verdict": "fail"})
		}
		return confkittest.Result(0, map[string]string{"verdict": "pass"})
	}}
	ok, tries, err := confkit.WaitSmoke(context.Background(), c, time.Minute, time.Millisecond)
	if err != nil || !ok || tries != 3 {
		t.Errorf("ok %t, tries %d, err %v", ok, tries, err)
	}
	c.Handler = func([]string, string) labkit.DeployerResult { return confkittest.Result(1, "garbage") }
	ok, _, err = confkit.WaitSmoke(context.Background(), c, time.Millisecond, time.Millisecond)
	if err != nil || ok {
		t.Errorf("garbage output: ok %t, err %v", ok, err)
	}
	if got := c.Commands(); got[0] != "smoke" {
		t.Errorf("commands = %v", got)
	}
}

func TestRunPlan(t *testing.T) {
	c := &confkittest.Commands{Handler: func([]string, string) labkit.DeployerResult {
		return confkittest.Result(3, map[string]any{"applyBlockers": []map[string]string{{"name": "preflight.clock"}}})
	}}
	res, p, err := confkit.RunPlan(context.Background(), c)
	if err != nil || res.ExitCode != 3 || p == nil || len(p.ApplyBlockers) != 1 {
		t.Errorf("res %+v, plan %+v, err %v", res, p, err)
	}
	c.Handler = func([]string, string) labkit.DeployerResult {
		return confkittest.Result(2, "lab.name: required field is missing")
	}
	if _, p, err := confkit.RunPlan(context.Background(), c); err != nil || p != nil {
		t.Errorf("text output: plan %+v, err %v", p, err)
	}
}

func TestStateFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pending-upload"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"install-state.json", "pending-upload/01J.json", "pending-upload/01J.json.sha256"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := confkit.StateFiles(dir)
	if err != nil || len(files) != 3 {
		t.Errorf("files %v, err %v", files, err)
	}
	pending, err := confkit.PendingRecords(dir)
	if err != nil || !reflect.DeepEqual(pending, []string{"01J.json"}) {
		t.Errorf("pending %v, err %v", pending, err)
	}
	if files, err := confkit.StateFiles(filepath.Join(dir, "absent")); err != nil || len(files) != 0 {
		t.Errorf("absent dir: %v %v", files, err)
	}
}

type fakeRemote struct{ out string }

func (f fakeRemote) Run(context.Context, string, []string) ([]byte, error) { return []byte(f.out), nil }

func TestServerSnapshotAndDiff(t *testing.T) {
	d := &confkittest.Driver{Files: map[string][]driver.FileEntry{"node1": {{Type: "f", Mode: "644", Size: 10, Path: "/etc/hosts"}, {Type: "d", Mode: "755", Path: "/var/lib/officina"}}}}
	lab := &driver.LabFile{Servers: []driver.Server{{Name: "node1", Address: "192.0.2.11"}}}
	before, err := confkit.SnapshotServer(context.Background(), d, fakeRemote{"bash 5.2\n"}, lab, "node1")
	if err != nil {
		t.Fatal(err)
	}
	d.Files["node1"] = []driver.FileEntry{{Type: "f", Mode: "644", Size: 99, Path: "/etc/hosts"}, {Type: "d", Mode: "700", Path: "/var/lib/officina"}, {Type: "f", Mode: "600", Path: "/var/lib/officina/x"}}
	after, err := confkit.SnapshotServer(context.Background(), d, fakeRemote{"bash 5.3\n"}, lab, "node1")
	if err != nil {
		t.Fatal(err)
	}
	diffs := confkit.DiffServer("node1", before, after)
	want := []string{"node1: changed /var/lib/officina (d 755 -> d 700)", "node1: created /var/lib/officina/x", "node1: package state changed"}
	if !reflect.DeepEqual(diffs, want) {
		t.Errorf("diffs =\n%v\nwant\n%v", diffs, want)
	}
	if len(confkit.DiffServer("node1", before, before)) != 0 {
		t.Error("identical snapshots differ")
	}
}

func TestFingerprintAndDiffCluster(t *testing.T) {
	cm := func(rv, data string) unstructured.Unstructured {
		return unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "v1", "kind": "ConfigMap",
			"metadata": map[string]any{"name": "x", "namespace": "a", "resourceVersion": rv, "managedFields": []any{map[string]any{"manager": rv}}},
			"data":     map[string]any{"k": data},
			"status":   map[string]any{"rv": rv},
		}}
	}
	if confkit.Fingerprint(cm("1", "v")) != confkit.Fingerprint(cm("2", "v")) {
		t.Error("server-maintained fields change the fingerprint")
	}
	if confkit.Fingerprint(cm("1", "v")) == confkit.Fingerprint(cm("1", "w")) {
		t.Error("a content change does not change the fingerprint")
	}
	a := confkit.Object{Resource: "configmaps", Namespace: "a", Name: "x"}
	b := confkit.Object{Resource: "leases.coordination.k8s.io", Namespace: "officina-system", Name: "officina-bootloader-run"}
	c := confkit.Object{Resource: "secrets", Namespace: "a", Name: "gone"}
	diffs := confkit.DiffCluster(confkit.ClusterSnapshot{a: "1", c: "1"}, confkit.ClusterSnapshot{a: "2", b: "1"}, func(o confkit.Object, _ string) bool { return o == b })
	if len(diffs) != 3 || diffs[0].Change != "changed" || diffs[1].Change != "created" || !diffs[1].Allowed || diffs[2].Change != "deleted" {
		t.Errorf("diffs = %+v", diffs)
	}
}

func TestSnapshotCluster(t *testing.T) {
	core := fake.NewClientset()
	list := metav1.Verbs{"get", "list"}
	core.Resources = []*metav1.APIResourceList{{GroupVersion: "v1", APIResources: []metav1.APIResource{
		{Name: "configmaps", Namespaced: true, Kind: "ConfigMap", Verbs: list},
		{Name: "configmaps/status", Namespaced: true, Kind: "ConfigMap", Verbs: list},
		{Name: "events", Namespaced: true, Kind: "Event", Verbs: list},
		{Name: "bindings", Namespaced: true, Kind: "Binding", Verbs: metav1.Verbs{"create"}},
	}}}
	cm := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "x", "namespace": "a"}}}
	ev := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Event", "metadata": map[string]any{"name": "e", "namespace": "a"}}}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		{Version: "v1", Resource: "configmaps"}: "ConfigMapList",
		{Version: "v1", Resource: "events"}:     "EventList",
	}, cm, ev)
	snap, err := confkit.SnapshotCluster(context.Background(), &labkit.Kube{Core: core, Dynamic: dyn})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap) != 1 || snap[confkit.Object{Resource: "configmaps", Namespace: "a", Name: "x"}] == "" {
		t.Errorf("snapshot = %v", snap)
	}
}

func TestMissingOptionIsUnreachable(t *testing.T) {
	res := checks.Execute(context.Background(), checks.Check{Name: "conf.x", Suite: checks.SuiteConformance, Run: func(context.Context, *checks.Env) (checks.Report, error) {
		return checks.Report{}, confkit.MissingOption("x")
	}}, nil)
	if res.Verdict != checks.Error {
		t.Errorf("verdict %s", res.Verdict)
	}
	if _, err := confkit.New(&checks.Env{}); err == nil {
		t.Error("a lab without a lab file was accepted")
	}
}
