// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck

import (
	"testing"

	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
)

func subchart(name string, values map[string]any, deps ...*chartv2.Dependency) *chartv2.Chart {
	return &chartv2.Chart{Metadata: &chartv2.Metadata{Name: name, Dependencies: deps}, Values: values}
}

func names(c *chartv2.Chart) []string {
	var out []string
	for _, d := range c.Dependencies() {
		out = append(out, d.Name())
	}
	return out
}

// Only the subcharts an install would render are checked: a condition that
// is false, in the chart's defaults or in the values given, drops its
// subchart, also below a subchart.
func TestDisabledSubchartsAreDropped(t *testing.T) {
	inner := subchart("upstream", map[string]any{"reports": map[string]any{"enabled": false}},
		&chartv2.Dependency{Name: "reports-server", Condition: "reports.enabled"},
		&chartv2.Dependency{Name: "crds", Condition: "crds.install"})
	inner.SetDependencies(subchart("reports-server", nil), subchart("crds", nil))
	parent := subchart("platform", map[string]any{"csi": map[string]any{"install": true}},
		&chartv2.Dependency{Name: "upstream"},
		&chartv2.Dependency{Name: "csi-operator", Condition: "missing.path, csi.install"},
		&chartv2.Dependency{Name: "extra", Alias: "extra-alias", Condition: "extraEnabled"})
	parent.SetDependencies(inner, subchart("csi-operator", nil), subchart("extra-alias", nil))

	dropDisabled(parent, map[string]any{
		"csi":          map[string]any{"install": false},
		"extraEnabled": true,
		"upstream":     map[string]any{"crds": map[string]any{"install": true}},
	})
	if got := names(parent); len(got) != 2 || got[0] != "upstream" || got[1] != "extra-alias" {
		t.Errorf("parent keeps %v", got)
	}
	if got := names(inner); len(got) != 1 || got[0] != "crds" {
		t.Errorf("subchart keeps %v", got)
	}
}
