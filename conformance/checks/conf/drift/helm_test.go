// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package drift

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// fakeHelmTool keeps one release's values.
type fakeHelmTool struct{ values map[string]string }

func (f *fakeHelmTool) SetValue(_ context.Context, _ labkit.Release, key, value string) error {
	f.values[key] = value
	return nil
}

func (f *fakeHelmTool) Value(_ context.Context, _ labkit.Release, key string) (string, bool, error) {
	v, ok := f.values[key]
	return v, ok, nil
}

func testLabEnv(t *testing.T, conformance bool) *checks.Env {
	t.Helper()
	body := "lab: {name: lab1, dnsZone: lab1.example.org}\n"
	if conformance {
		body += "conformance: {enabled: true}\n"
	}
	p := filepath.Join(t.TempDir(), "lab.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return &checks.Env{Lab: checks.Lab{ConfigPath: p}}
}

// The lab source changes a cert-manager value by hand through Helm and
// sees it restored once the value is back.
func TestLabSourceHelmValue(t *testing.T) {
	h := &fakeHelmTool{values: map[string]string{HelmKey: "2"}}
	s := &LabSource{Lab: &confkit.Lab{Env: testLabEnv(t, true)}, Helm: h}
	c, err := s.Make(context.Background(), HelmValue)
	if err != nil {
		t.Fatal(err)
	}
	if h.values[HelmKey] == "2" || c.Match != HelmMatch {
		t.Errorf("value %q, change %+v", h.values[HelmKey], c)
	}
	if ok, _ := s.Restored(context.Background(), c); ok {
		t.Error("restored while the hand-made value is set")
	}
	h.values[HelmKey] = "2"
	if ok, err := s.Restored(context.Background(), c); err != nil || !ok {
		t.Errorf("not restored after the value is back: %v", err)
	}
}

// On a lab without conformance.enabled the runner changes nothing.
func TestLabSourceHelmValueNeedsATestLab(t *testing.T) {
	h := &fakeHelmTool{values: map[string]string{HelmKey: "2"}}
	s := &LabSource{Lab: &confkit.Lab{Env: testLabEnv(t, false)}, Helm: h}
	if _, err := s.Make(context.Background(), HelmValue); err == nil {
		t.Fatal("a work lab was changed")
	}
	if h.values[HelmKey] != "2" {
		t.Error("the value changed")
	}
}
