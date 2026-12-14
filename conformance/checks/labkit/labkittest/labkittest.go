// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package labkittest builds fake cluster clients for the unit tests of the
// smoke checks and conformance scenarios.
package labkittest

import (
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// listKinds names the list kind of every custom resource the checks read.
var listKinds = map[schema.GroupVersionResource]string{
	labkit.ApplicationGVR:     "ApplicationList",
	labkit.HelmChartGVR:       "HelmChartList",
	labkit.HelmChartConfigGVR: "HelmChartConfigList",
	labkit.CertificateGVR:     "CertificateList",
	labkit.HTTPRouteGVR:       "HTTPRouteList",
	labkit.TLSRouteGVR:        "TLSRouteList",
}

// Kube returns cluster clients backed by fakes: typed objects go to the
// typed client, unstructured objects to the dynamic client.
func Kube(objects ...runtime.Object) *labkit.Kube {
	var typed, dyn []runtime.Object
	for _, o := range objects {
		if _, ok := o.(*unstructured.Unstructured); ok {
			dyn = append(dyn, o)
		} else {
			typed = append(typed, o)
		}
	}
	return &labkit.Kube{
		Core:    fake.NewClientset(typed...),
		Dynamic: dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, dyn...),
	}
}

// Object builds an unstructured object.
func Object(apiVersion, kind, namespace, name string, fields map[string]any) *unstructured.Unstructured {
	o := map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": map[string]any{"name": name}}
	if namespace != "" {
		o["metadata"].(map[string]any)["namespace"] = namespace
	}
	for k, v := range fields {
		o[k] = v
	}
	return &unstructured.Unstructured{Object: o}
}
