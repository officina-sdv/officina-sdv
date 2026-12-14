// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package confkit

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// CephClusterGVR is the Rook CephCluster resource.
var CephClusterGVR = schema.GroupVersionResource{Group: "ceph.rook.io", Version: "v1", Resource: "cephclusters"}

// Health is the state of the lab after a disruption.
type Health struct {
	OpenBaoUnsealed bool   `json:"openbaoUnsealed"`
	AppsHealthy     bool   `json:"applicationsSyncedHealthy"`
	CephHealth      string `json:"cephHealth"`
}

// OK reports whether everything recovered.
func (h Health) OK() bool { return h.OpenBaoUnsealed && h.AppsHealthy && h.CephHealth == "HEALTH_OK" }

// OpenBaoSealed asks every OpenBao pod for its seal status; the secret store
// counts as sealed when any running pod is sealed or none answers.
func OpenBaoSealed(ctx context.Context, k *labkit.Kube) (bool, error) {
	pods, err := k.Pods(ctx, "openbao")
	if err != nil {
		return true, err
	}
	answered := false
	for _, p := range pods {
		if !strings.HasPrefix(p.Name, "openbao-") || p.Status.Phase != "Running" {
			continue
		}
		out, _, _ := k.Exec(ctx, "openbao", p.Name, "openbao", []string{"bao", "status", "-format=json"})
		sealed, err := ParseSealStatus(out)
		if err != nil {
			continue
		}
		answered = true
		if sealed {
			return true, nil
		}
	}
	if !answered {
		return true, errors.New("no OpenBao pod reported its seal status")
	}
	return false, nil
}

// ParseSealStatus parses "bao status -format=json".
func ParseSealStatus(data []byte) (bool, error) {
	var st struct {
		Sealed *bool `json:"sealed"`
	}
	if err := json.Unmarshal(data, &st); err != nil || st.Sealed == nil {
		return true, errors.New("no seal status")
	}
	return *st.Sealed, nil
}

// CephHealth returns the health of the Rook CephCluster.
func CephHealth(ctx context.Context, k *labkit.Kube) (string, error) {
	items, err := k.List(ctx, CephClusterGVR, "rook-ceph")
	if err != nil {
		return "", err
	}
	for _, i := range items {
		if h := labkit.NestedString(i.Object, "status", "ceph", "health"); h != "" {
			return h, nil
		}
	}
	return "", errors.New("no CephCluster reports its health")
}

// AppsHealthy reports whether every Argo CD application is Synced and Healthy.
func AppsHealthy(ctx context.Context, k *labkit.Kube) (bool, error) {
	items, err := k.List(ctx, labkit.ApplicationGVR, "")
	if err != nil {
		return false, err
	}
	for _, i := range items {
		if labkit.NestedString(i.Object, "status", "sync", "status") != "Synced" || labkit.NestedString(i.Object, "status", "health", "status") != "Healthy" {
			return false, nil
		}
	}
	return len(items) > 0, nil
}

// LabHealth reads the lab's health; an unreachable cluster is unhealthy.
func (l *Lab) LabHealth(ctx context.Context) (Health, error) {
	k, err := l.Kube()
	if err != nil {
		return Health{}, nil
	}
	var h Health
	sealed, _ := OpenBaoSealed(ctx, k)
	h.OpenBaoUnsealed = !sealed
	h.AppsHealthy, _ = AppsHealthy(ctx, k)
	h.CephHealth, _ = CephHealth(ctx, k)
	return h, nil
}
