// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package secretage

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

func (f *fakeSource) ConformanceEnabled(context.Context) (bool, error) { return !f.noConformance, nil }

const conformanceEntry = "sso-officina-conformance"

func conformancePath(t *testing.T, f *fakeSource) string {
	t.Helper()
	for _, e := range f.inv {
		if e.Name == conformanceEntry {
			if !e.ConformanceOnly || e.Rotation != "keycloak-grace" || e.Path != "kv/officina/sso/officina-conformance" {
				t.Fatalf("inventory entry %+v, want a conformance-only keycloak-grace entry at kv/officina/sso/officina-conformance", e)
			}
			return e.Path
		}
	}
	t.Fatalf("inventory has no entry %s", conformanceEntry)
	return ""
}

// Conformance-only entries are checked on test labs and must be absent
// elsewhere.
func TestConformanceOnlyEntries(t *testing.T) {
	f := newFake(t)
	path := conformancePath(t, f)
	delete(f.rotatedAt, path)
	if rep := evaluate(t, f); rep.Verdict != checks.Fail || !observed(rep, conformanceEntry+": no entry") {
		t.Errorf("test lab without the entry: verdict %s, %v", rep.Verdict, rep.Observations)
	}

	f = newFake(t)
	f.noConformance = true
	// No conformance-only entry exists on such a lab.
	for _, e := range f.inv {
		if e.ConformanceOnly {
			delete(f.rotatedAt, e.Path)
			f.paths = slices.DeleteFunc(f.paths, func(p string) bool { return p == e.Path })
		}
	}
	if rep := evaluate(t, f); rep.Verdict != checks.Pass {
		t.Errorf("lab without conformance: verdict %s, %v", rep.Verdict, rep.Observations)
	}
	f.paths = append(f.paths, path)
	if rep := evaluate(t, f); rep.Verdict != checks.Fail || !observed(rep, path+" exists on a lab without conformance") {
		t.Errorf("conformance-only path on a lab without conformance: verdict %s, %v", rep.Verdict, rep.Observations)
	}
}

type fakeMetadata struct {
	rotatedAt map[string]time.Time
	paths     []string
}

func (m *fakeMetadata) RotatedAt(_ context.Context, p string) (time.Time, bool, error) {
	t, ok := m.rotatedAt[p]
	return t, ok, nil
}

func (m *fakeMetadata) Paths(context.Context) ([]string, error) { return m.paths, nil }

// The lab source reads metadata through the runner's metadata-only
// credential.
func TestLabSourceReadsMetadata(t *testing.T) {
	m := &fakeMetadata{rotatedAt: map[string]time.Time{"kv/officina/sso/harbor": now.Add(-time.Hour)},
		paths: []string{"kv/officina/sso/harbor", "kv/officina/smoke/canary"}}
	s := &LabSource{Metadata: m, Clock: func() time.Time { return now }}
	at, ok, err := s.RotatedAt(context.Background(), "kv/officina/sso/harbor")
	if err != nil || !ok || !at.Equal(now.Add(-time.Hour)) {
		t.Errorf("rotatedAt %v %v %v", at, ok, err)
	}
	paths, err := s.KVPaths(context.Background())
	if err != nil || !slices.Equal(paths, m.paths) {
		t.Errorf("paths %v %v", paths, err)
	}
}

func TestLabSourceWithoutConformance(t *testing.T) {
	s := &LabSource{MetadataErr: labkit.ErrNeedsConformance, Clock: func() time.Time { return now }}
	_, _, err := s.RotatedAt(context.Background(), "kv/officina/sso/harbor")
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "conformance.enabled") {
		t.Errorf("rotatedAt without conformance: %v", err)
	}
	if _, err := s.KVPaths(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Errorf("paths without conformance: %v", err)
	}
}

func TestLabSourceReadsTheConformanceSwitch(t *testing.T) {
	for _, c := range []struct {
		values map[string]any
		want   bool
	}{
		{map[string]any{"conformance": map[string]any{"enabled": true}}, true},
		{map[string]any{"conformance": map[string]any{"enabled": false}}, false},
		{map[string]any{}, false},
	} {
		root := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
			"metadata": map[string]any{"name": "officina-sdv", "namespace": "argocd"},
			"spec":     map[string]any{"source": map[string]any{"helm": map[string]any{"valuesObject": c.values}}},
		}}
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
			map[schema.GroupVersionResource]string{labkit.ApplicationGVR: "ApplicationList"}, root)
		s := &LabSource{Kube: &labkit.Kube{Dynamic: dyn}}
		got, err := s.ConformanceEnabled(context.Background())
		if err != nil || got != c.want {
			t.Errorf("values %v: enabled %v, err %v; want %v", c.values, got, err, c.want)
		}
	}
}
