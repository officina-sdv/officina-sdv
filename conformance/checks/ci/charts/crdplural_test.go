// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"slices"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/charts"
)

// A kind that a rendered CRD defines has the CRD's plural as its resource:
// Argo Events names EventBus's resource "eventbus", not "eventbuses", and a
// ClusterRole that grants the guessed plural grants nothing.
func TestDeriveRulesUsesTheCRDPlural(t *testing.T) {
	objs, err := charts.ParseObjects([]byte(`apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: eventbus.argoproj.io
spec:
  group: argoproj.io
  names:
    kind: EventBus
    plural: eventbus
---
apiVersion: argoproj.io/v1alpha1
kind: EventBus
metadata:
  name: default
  namespace: officina-system
---
apiVersion: argoproj.io/v1alpha1
kind: Sensor
metadata:
  name: break-glass
  namespace: officina-system
`))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := charts.DeriveRules(objs)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []charts.Rule{
		{APIGroup: "argoproj.io", Resource: "eventbus"},
		{APIGroup: "argoproj.io", Resource: "sensors"}, // no CRD rendered: the guessed plural
		{APIGroup: "apiextensions.k8s.io", Resource: "customresourcedefinitions"},
	} {
		if !slices.Contains(rules, want) {
			t.Errorf("rules %v lack %v", rules, want)
		}
	}
	if slices.Contains(rules, charts.Rule{APIGroup: "argoproj.io", Resource: "eventbuses"}) {
		t.Errorf("rules %v hold the guessed plural eventbuses", rules)
	}
}
