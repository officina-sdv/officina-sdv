// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

func TestUnsealKeyStepPassesTheKeyOnlyForTheRun(t *testing.T) {
	vars := filepath.Join(t.TempDir(), "run1", "unseal-vars.json")
	step := &stages.UnsealKeyStep{
		Probe:    func(context.Context) ([]stages.ServerKey, error) { return keyServers(false, ""), nil },
		VarsFile: vars, StateDir: t.TempDir(), RunID: "run1", Terminal: io.Discard,
	}
	cleanup, err := step.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(vars)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("vars file: %v %v", st, err)
	}
	data, _ := os.ReadFile(vars) //nolint:gosec // test file
	var v map[string]string
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	key, err := base64.StdEncoding.DecodeString(v["openbao_unseal_key_b64"])
	if err != nil || len(key) != 32 || v["openbao_unseal_key_sha256"] != keySum(key) {
		t.Errorf("vars %v", err)
	}
	cleanup()
	if _, err := os.Stat(vars); !os.IsNotExist(err) {
		t.Error("the key stayed on disk after the run")
	}

	// Nothing to place: no vars file at all.
	step.Probe = func(context.Context) ([]stages.ServerKey, error) { return keyServers(true, "x"), nil }
	step.StateDir = t.TempDir()
	step.HandedOver = func(context.Context) (bool, error) { return true, nil }
	cleanup, err = step.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cleanup()
	if _, err := os.Stat(vars); !os.IsNotExist(err) {
		t.Error("a vars file without a key to place")
	}
}

func TestHandoverRecorded(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewClientset()
	if ok, err := stages.HandoverRecorded(ctx, kube); ok || err != nil {
		t.Errorf("no ConfigMap: %v %v", ok, err)
	}
	for state, want := range map[string]bool{openbao.StateInitialising: false, openbao.StateHandedOver: true, openbao.StateConfigured: true} {
		_ = kube.CoreV1().ConfigMaps(stages.SystemNamespace).Delete(ctx, openbao.HandoverConfigMap, metav1.DeleteOptions{})
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: openbao.HandoverConfigMap, Namespace: stages.SystemNamespace}, Data: map[string]string{"state": state}}
		if _, err := kube.CoreV1().ConfigMaps(stages.SystemNamespace).Create(ctx, cm, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		if ok, err := stages.HandoverRecorded(ctx, kube); ok != want || err != nil {
			t.Errorf("state %s: %v %v", state, ok, err)
		}
	}
}
