// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"encoding/json"
	"errors"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/officina-sdv/officina-sdv/internal/cephreadiness"
)

// readinessAPI uses the deployer's existing credential without write authority
// in this adapter. Lists are filtered and bounded; pagination is refused by the core.
type readinessAPI struct {
	client dynamic.Interface
	store  string
}

func (a readinessAPI) Get(ctx context.Context, path string) ([]byte, error) {
	var obj any
	var err error
	switch path {
	case cephreadiness.ClusterPath:
		obj, err = a.client.Resource(cephClusterResource).Namespace(cephNamespace).Get(ctx, "rook-ceph", metav1.GetOptions{})
	case cephreadiness.StorePath(a.store):
		obj, err = a.client.Resource(schema.GroupVersionResource{Group: "ceph.rook.io", Version: "v1", Resource: "cephobjectstores"}).Namespace(cephNamespace).Get(ctx, a.store, metav1.GetOptions{})
	case cephreadiness.DeploymentsPath:
		obj, err = a.client.Resource(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}).Namespace(cephNamespace).List(ctx, metav1.ListOptions{LabelSelector: "app=rook-ceph-osd", Limit: 17})
	default:
		return nil, errors.New("unsupported readiness read")
	}
	if err != nil {
		return nil, errors.New("readiness API unavailable")
	}
	data, err := json.Marshal(obj)
	if len(data) > cephreadiness.MaxOutputBytes {
		return nil, errors.New("readiness response too large")
	}
	return data, err
}
func (a readinessAPI) Patch(context.Context, string, []byte) error {
	return errors.New("read-only readiness adapter")
}
