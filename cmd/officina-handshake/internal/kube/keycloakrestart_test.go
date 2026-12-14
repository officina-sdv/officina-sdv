// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kube_test

import (
	"context"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/rotation"
)

// The identity provider (inventory kind Keycloak) restarts through the
// StatefulSet its operator runs under the same name, one replica at a time.
func TestKeycloakConsumerRestartsItsStatefulSet(t *testing.T) {
	f, c := newClient(t)
	ctx := context.Background()
	const path = "/apis/apps/v1/namespaces/keycloak/statefulsets/keycloak"
	f.objects[path] = map[string]any{
		"metadata": map[string]any{"name": "keycloak", "generation": float64(1)}, "spec": map[string]any{"replicas": 2}}
	cons := rotation.Consumer{Namespace: "keycloak", Kind: "Keycloak", Name: "keycloak"}
	if err := c.RolloutRestart(ctx, cons); err != nil {
		t.Fatal(err)
	}
	if len(f.patches) != 1 || !strings.HasPrefix(f.patches[0], path+" ") {
		t.Errorf("patches %v, want the StatefulSet keycloak", f.patches)
	}
	if err := c.WaitRollout(ctx, cons); err != nil {
		t.Errorf("wait: %v", err)
	}
}
