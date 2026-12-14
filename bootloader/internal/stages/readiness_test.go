// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"time"

	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/internal/cephreadiness"
)

func TestReadinessAPIOnlyReadsFixedResources(t *testing.T) {
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{{Group: "apps", Version: "v1", Resource: "deployments"}: "DeploymentList"})
	api := readinessAPI{client: dyn, store: "officina"}
	ctx := context.Background()
	for _, path := range []string{"/api/v1/secrets", cephreadiness.StorePath("other"), cephreadiness.DeploymentsPath + "&limit=99"} {
		if _, err := api.Get(ctx, path); err == nil {
			t.Fatalf("accepted %s", path)
		}
	}
	if err := api.Patch(ctx, cephreadiness.ClusterPath, nil); err == nil {
		t.Fatal("patch allowed")
	}
	if len(dyn.Actions()) != 0 {
		t.Fatal("forbidden request reached API")
	}
	if _, err := api.Get(ctx, cephreadiness.DeploymentsPath); err != nil {
		t.Fatal(err)
	}
	action := dyn.Actions()[0].(ktesting.ListAction)
	if action.GetNamespace() != "rook-ceph" || action.GetListRestrictions().Labels.String() != "app=rook-ceph-osd" {
		t.Fatal(action)
	}
}

func TestDeployerReadsCommonReceiptAndRefusesExpiry(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile("../../../conformance/fixtures/ceph-readiness-order/testdata/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cfg, err := cephreadiness.DecodeConfig(read("config"))
	if err != nil {
		t.Fatal(err)
	}
	var receipt cephreadiness.Receipt
	if err := json.Unmarshal(read("receipt"), &receipt); err != nil {
		t.Fatal(err)
	}
	receipt.StartedAt = time.Now().Unix() - 2
	receipt.CompletedAt = receipt.StartedAt + 1
	annotations, err := cephreadiness.EncodeScalars(receipt)
	if err != nil {
		t.Fatal(err)
	}
	var objects []runtime.Object
	for _, name := range []string{"cluster", "store"} {
		u := &unstructured.Unstructured{}
		if err := json.Unmarshal(read(name), &u.Object); err != nil {
			t.Fatal(err)
		}
		if name == "cluster" {
			u.SetAnnotations(annotations)
		}
		objects = append(objects, u)
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(read("deployments"), &list); err != nil {
		t.Fatal(err)
	}
	for i := range list.Items {
		u := &unstructured.Unstructured{Object: list.Items[i]}
		u.SetAPIVersion("apps/v1")
		u.SetKind("Deployment")
		u.SetLabels(map[string]string{"app": "rook-ceph-osd"})
		objects = append(objects, u)
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{{Group: "apps", Version: "v1", Resource: "deployments"}: "DeploymentList"}, objects...)
	c := &config.Config{}
	c.PoC.CephAuthWarningReadiness.Enabled = true
	s := Stage4{Config: c, Readiness: &cfg}
	ok, message, err := s.storageHealthy(context.Background(), dyn)
	if err != nil || !ok || !strings.Contains(message, "AUTH_INSECURE_KEYS_ALLOWED") {
		t.Fatalf("healthy=%v message=%s err=%v", ok, message, err)
	}
	if err := s.freshStorage(context.Background(), dyn); err != nil {
		t.Fatal(err)
	}
	cluster, err := dyn.Resource(cephClusterResource).Namespace("rook-ceph").Get(context.Background(), "rook-ceph", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	annotations["officina-sdv.github.io/cr-startedAt"] = "1"
	cluster.SetAnnotations(annotations)
	if _, err := dyn.Resource(cephClusterResource).Namespace("rook-ceph").Update(context.Background(), cluster, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.freshStorage(context.Background(), dyn); err == nil {
		t.Fatal("expired receipt allowed next mutation")
	}
}
