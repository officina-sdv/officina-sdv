// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kube_test

import (
	"context"
	"errors"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/kube"
)

// CreateSecret creates a Secret once and never overwrites an existing one.
func TestCreateSecretIsCreateOnly(t *testing.T) {
	f, c := newClient(t)
	ctx := context.Background()
	labels := map[string]string{"app.kubernetes.io/component": "break-glass-handover"}
	if err := c.CreateSecret(ctx, "officina-handshake", "break-glass-keycloak-run1", "Opaque",
		map[string]string{"password": "pw-canary"}, labels, nil); err != nil {
		t.Fatal(err)
	}
	o := f.objects["/api/v1/namespaces/officina-handshake/secrets/break-glass-keycloak-run1"]
	if o == nil || o["type"] != "Opaque" {
		t.Fatalf("created %v", o)
	}
	md, _ := o["metadata"].(map[string]any)
	if l, _ := md["labels"].(map[string]any); l["app.kubernetes.io/component"] != "break-glass-handover" {
		t.Errorf("labels %v", md["labels"])
	}
	err := c.CreateSecret(ctx, "officina-handshake", "break-glass-keycloak-run1", "Opaque", map[string]string{"password": "other"}, nil, nil)
	if !errors.Is(err, kube.ErrSecretExists) {
		t.Errorf("second create: %v, want ErrSecretExists", err)
	}
}

// The Argo Workflows SSO account's token Secret is created when missing
// and left alone afterwards.
func TestEnsureServiceAccountToken(t *testing.T) {
	f, c := newClient(t)
	ctx := context.Background()
	created, err := c.EnsureServiceAccountToken(ctx, "officina-handshake", "officina-admin-rotation")
	if err != nil || !created {
		t.Fatalf("first run: created %v, %v", created, err)
	}
	o := f.objects["/api/v1/namespaces/officina-handshake/secrets/officina-admin-rotation.service-account-token"]
	if o == nil || o["type"] != "kubernetes.io/service-account-token" {
		t.Fatalf("token Secret %v", o)
	}
	md, _ := o["metadata"].(map[string]any)
	if a, _ := md["annotations"].(map[string]any); a["kubernetes.io/service-account.name"] != "officina-admin-rotation" {
		t.Errorf("annotations %v", md["annotations"])
	}
	created, err = c.EnsureServiceAccountToken(ctx, "officina-handshake", "officina-admin-rotation")
	if err != nil || created {
		t.Errorf("second run: created %v, %v", created, err)
	}
}
