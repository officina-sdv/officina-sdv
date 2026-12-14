// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var loopDevices = []any{
	map[string]any{"node": "lab0-control-plane", "device": "/dev/loop20"},
	map[string]any{"node": "lab0-worker", "device": "/dev/loop21"},
	map[string]any{"node": "lab0-worker2", "device": "/dev/loop22"},
}

// renderRootWith renders the root chart with the test lab's values and
// lab.cephDevices.
func renderRootWith(t *testing.T, devices []any) []map[string]any {
	t.Helper()
	data, err := os.ReadFile("../../../../conformance/testdata/charts/lab-values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var vals map[string]any
	if err := yaml.Unmarshal(data, &vals); err != nil {
		t.Fatal(err)
	}
	if devices != nil {
		vals["lab"].(map[string]any)["cephDevices"] = devices
	}
	return renderChartDocs(t, "charts/officina-sdv", "officina-sdv", "argocd", vals)
}

// The root application passes the lab's loop devices to the object store
// and, only then, lets the Rook operator use loop devices.
func TestRootPassesTheLoopDevicesToTheObjectStore(t *testing.T) {
	app := named(renderRootWith(t, loopDevices), "Application", "object-store")
	vals, _ := dig(app, "spec", "source", "helm", "valuesObject").(map[string]any)
	if got := dig(vals, "lab", "cephDevices"); !reflect.DeepEqual(got, loopDevices) {
		t.Errorf("object-store lab.cephDevices %v, want %v", got, loopDevices)
	}
	if dig(vals, "rook-ceph", "allowLoopDevices") != true {
		t.Errorf("object-store rook-ceph.allowLoopDevices %v, want true", dig(vals, "rook-ceph", "allowLoopDevices"))
	}

	app = named(renderRootDocs(t), "Application", "object-store")
	vals, _ = dig(app, "spec", "source", "helm", "valuesObject").(map[string]any)
	if v := dig(vals, "rook-ceph", "allowLoopDevices"); v != nil && v != false {
		t.Errorf("without loop devices rook-ceph.allowLoopDevices %v", v)
	}
}

func objectStoreDocs(t *testing.T, devices []any) []map[string]any {
	t.Helper()
	vals := map[string]any{}
	if devices != nil {
		vals["lab"] = map[string]any{"cephDevices": devices}
		vals["rook-ceph"] = map[string]any{"allowLoopDevices": true}
	}
	return renderChartDocs(t, "charts/platform/object-store", "object-store", "rook-ceph-operator", vals)
}

// With loop devices the Ceph cluster runs one OSD on each named node's
// device and nothing else; without them, the partition label selects the
// devices on every node.
func TestObjectStoreRunsOSDsOnTheNamedLoopDevices(t *testing.T) {
	docs := objectStoreDocs(t, loopDevices)
	storage, _ := dig(named(docs, "CephCluster", "rook-ceph"), "spec", "storage").(map[string]any)
	if storage["useAllNodes"] != false || storage["useAllDevices"] != false {
		t.Errorf("storage %v: want useAllNodes and useAllDevices false", storage)
	}
	if _, ok := storage["devicePathFilter"]; ok {
		t.Errorf("storage %v: a device filter next to the named devices", storage)
	}
	want := []any{
		map[string]any{"name": "lab0-control-plane", "devices": []any{map[string]any{"name": "/dev/loop20"}}},
		map[string]any{"name": "lab0-worker", "devices": []any{map[string]any{"name": "/dev/loop21"}}},
		map[string]any{"name": "lab0-worker2", "devices": []any{map[string]any{"name": "/dev/loop22"}}},
	}
	if !reflect.DeepEqual(storage["nodes"], want) {
		t.Errorf("storage.nodes %v, want %v", storage["nodes"], want)
	}
	if v := dig(named(docs, "ConfigMap", "rook-ceph-operator-config"), "data", "ROOK_CEPH_ALLOW_LOOP_DEVICES"); v != "true" {
		t.Errorf("ROOK_CEPH_ALLOW_LOOP_DEVICES %v, want true", v)
	}

	docs = objectStoreDocs(t, nil)
	storage, _ = dig(named(docs, "CephCluster", "rook-ceph"), "spec", "storage").(map[string]any)
	if storage["useAllNodes"] != true || storage["devicePathFilter"] != "^/dev/disk/by-partlabel/officina-ceph$" || storage["nodes"] != nil {
		t.Errorf("storage on servers %v", storage)
	}
	if v := dig(named(docs, "ConfigMap", "rook-ceph-operator-config"), "data", "ROOK_CEPH_ALLOW_LOOP_DEVICES"); v != "false" {
		t.Errorf("on servers ROOK_CEPH_ALLOW_LOOP_DEVICES %v, want false", v)
	}
}

// The CSI operator is not installed (the lab uses the object store only),
// so the Rook operator creates none of its resources: otherwise it stops on
// the missing CephConnection kind before the monitors start.
func TestRookCreatesNoCSIOperatorResources(t *testing.T) {
	for _, devices := range [][]any{nil, loopDevices} {
		cm := named(objectStoreDocs(t, devices), "ConfigMap", "rook-ceph-operator-config")
		if v := dig(cm, "data", "ROOK_CREATE_CSI_OPERATOR_RESOURCES"); v != "false" {
			t.Errorf("ROOK_CREATE_CSI_OPERATOR_RESOURCES %v, want false", v)
		}
	}
}

// The Rook operator still watches the CSI operator's ClientProfile kind,
// and deletes its CephConnection and ClientProfile, when it creates no CSI
// operator resources: without the kinds it stops about two minutes after
// every start. The object store installs exactly these two kinds, in the
// version the operator uses, and nothing else of CSI: no CSI operator, no
// driver and no object of the group.
func TestObjectStoreInstallsTheCSIKindsWithoutCSI(t *testing.T) {
	for _, devices := range [][]any{nil, loopDevices} {
		app := named(renderRootWith(t, devices), "Application", "object-store")
		vals, _ := dig(app, "spec", "source", "helm", "valuesObject").(map[string]any)
		docs := installedDocs(t, "charts/platform/object-store", "object-store", "rook-ceph-operator", vals)

		kinds := map[string]any{}
		for _, d := range docs {
			name, _ := dig(d, "metadata", "name").(string)
			if api, _ := d["apiVersion"].(string); strings.HasPrefix(api, "csi.ceph.io/") {
				t.Errorf("%s %s of %s is installed", d["kind"], name, api)
			}
			switch d["kind"] {
			case "CustomResourceDefinition":
				if dig(d, "spec", "group") != "csi.ceph.io" {
					continue
				}
				var versions []any
				vs, _ := dig(d, "spec", "versions").([]any)
				for _, v := range vs {
					if m, _ := v.(map[string]any); m["served"] == true {
						versions = append(versions, m["name"])
					}
				}
				kinds[name] = versions
			case "Deployment", "DaemonSet", "StatefulSet", "Job":
				if strings.Contains(name, "csi") {
					t.Errorf("%s %s is installed", d["kind"], name)
				}
				cs, _ := dig(d, "spec", "template", "spec", "containers").([]any)
				for _, c := range cs {
					image, _ := c.(map[string]any)["image"].(string)
					if strings.Contains(image, "csi") || !strings.Contains(image, "@sha256:") {
						t.Errorf("%s %s runs image %s", d["kind"], name, image)
					}
				}
			}
		}
		want := map[string]any{
			"clientprofiles.csi.ceph.io":  []any{"v1"},
			"cephconnections.csi.ceph.io": []any{"v1"},
		}
		if !reflect.DeepEqual(kinds, want) {
			t.Errorf("installed kinds of csi.ceph.io %v, want %v", kinds, want)
		}
	}
}
