// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// Stage 2 records conformance.enabled of the first install in ConfigMap
// officina-gateway/lab-conformance and never overwrites it: plan compares
// later configurations with it.
func TestStage2RecordsTheConformanceSwitch(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		kube := fake.NewClientset()
		cert, key := testCA(t, "Lab CA")
		tofu := &fakeTofu{plans: [][]byte{tofuPlanJSON(t)}}
		s2 := newStage2(t, kube, tofu, cert, key)
		s2.Config.Conformance.Enabled = enabled
		reg, err := stages.NewRegistry(nopStage{1}, s2)
		if err != nil {
			t.Fatal(err)
		}
		var nir *stages.NotInReleaseError
		if _, err := reg.Run(context.Background(), planWith()); !errors.As(err, &nir) {
			t.Fatalf("run: %v", err)
		}
		cm, err := kube.CoreV1().ConfigMaps("officina-gateway").Get(context.Background(), "lab-conformance", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("enabled %v: %v", enabled, err)
		}
		want := "false"
		if enabled {
			want = "true"
		}
		if cm.Data["enabled"] != want || len(cm.Data) != 1 {
			t.Errorf("enabled %v: lab-conformance %v, want enabled=%s", enabled, cm.Data, want)
		}
	}
}

func TestLabConformanceIsNeverReplaced(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewClientset()
	if err := stages.EnsureLabConformance(ctx, kube, true); err != nil {
		t.Fatal(err)
	}
	if err := stages.EnsureLabConformance(ctx, kube, false); err != nil {
		t.Fatal(err)
	}
	cm, err := kube.CoreV1().ConfigMaps("officina-gateway").Get(ctx, "lab-conformance", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if cm.Data["enabled"] != "true" {
		t.Errorf("lab-conformance was overwritten: %v", cm.Data)
	}
}
