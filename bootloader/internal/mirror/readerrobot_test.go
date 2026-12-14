// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"context"
	"testing"
)

// The smoke suite's registry account reads only: the scan-all schedule and
// the mirror project's settings, repositories, artefacts, scans and
// accessories. It expires after one day, Harbor's shortest lifetime.
func TestReaderRobotOnlyReads(t *testing.T) {
	h, c := newAPIHarbor(t)
	r, err := c.CreateReader(context.Background(), "officina-smoke-run1")
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "robot$officina-mirror+officina-smoke-run1" || r.Secret != "s3cret" {
		t.Errorf("reader %+v", r)
	}
	if len(h.robots) != 1 {
		t.Fatalf("robots %d", len(h.robots))
	}
	body := h.robots[0]
	if body["name"] != "officina-smoke-run1" || body["level"] != "system" || body["duration"] != float64(1) {
		t.Errorf("reader request %v", body)
	}
	readOnly := map[string]bool{"read": true, "list": true, "pull": true}
	got := map[string]bool{}
	perms, _ := body["permissions"].([]any)
	for _, p := range perms {
		pm, _ := p.(map[string]any)
		access, _ := pm["access"].([]any)
		for _, a := range access {
			am, _ := a.(map[string]any)
			action, _ := am["action"].(string)
			if !readOnly[action] {
				t.Errorf("reader may %s %v", action, am["resource"])
			}
			got[pm["kind"].(string)+"/"+pm["namespace"].(string)+"/"+am["resource"].(string)+":"+action] = true
		}
	}
	for _, want := range []string{
		"system///scan-all:read",
		"project/officina-mirror/repository:list", "project/officina-mirror/repository:pull",
		"project/officina-mirror/artifact:list", "project/officina-mirror/artifact:read", //nolint:misspell // Harbor resource name
		"project/officina-mirror/scan:read", "project/officina-mirror/accessory:list",
	} {
		if !got[want] {
			t.Errorf("reader lacks %s; has %v", want, got)
		}
	}
}
