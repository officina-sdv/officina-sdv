// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"slices"
	"testing"
)

// The storage job receives the lab zone, so that the deployer's object
// store roles also trust the administrators' identity-provider tokens.
func TestStorageJobReceivesTheLabZone(t *testing.T) {
	_, vals := handshakeApp(t, renderRootDocs(t), "handshake-storage")
	img, _ := vals["image"].(map[string]any)
	if img == nil {
		img = map[string]any{}
		vals["image"] = img
	}
	img["digest"] = testDigest
	docs := renderChartDocs(t, "charts/platform/handshake", "handshake-storage", "officina-handshake", vals)
	j := named(docs, "Job", "officina-handshake-storage")
	if j == nil {
		t.Fatal("no storage job")
	}
	if a := args(podSpec(t, j)); !slices.Contains(a, "--keycloak-zone=lab1.example.org") {
		t.Errorf("storage job args %v lack the lab zone", a)
	}
}
