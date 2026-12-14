// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"context"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// kind installs its own local-path-provisioner with a cluster role and
// binding of the same names as the locked one that stage 2 installs, so
// stage 2 fails with "already exists". Create removes them with kind's
// StorageClass and namespace.
func TestCreateRemovesKindsLocalPathClusterRole(t *testing.T) {
	e := newAuthEnv(t)
	ctx := context.Background()
	if _, err := e.kube.RbacV1().ClusterRoles().Create(ctx,
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "local-path-provisioner-role"}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.kube.RbacV1().ClusterRoleBindings().Create(ctx,
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "local-path-provisioner-bind"}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := e.runner.Create(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.kube.RbacV1().ClusterRoles().Get(ctx, "local-path-provisioner-role", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Errorf("ClusterRole local-path-provisioner-role kept: %v", err)
	}
	if _, err := e.kube.RbacV1().ClusterRoleBindings().Get(ctx, "local-path-provisioner-bind", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Errorf("ClusterRoleBinding local-path-provisioner-bind kept: %v", err)
	}
	// A second create finds nothing to delete and succeeds.
	if err := e.runner.Create(ctx); err != nil {
		t.Fatal(err)
	}
}
