// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package labkit holds what the smoke checks and the conformance scenarios
// share: access to the cluster, the object store, the lab registry and the
// deployer, and the repository files they compare the lab with.
package labkit

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/remotecommand"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// Resources read through the dynamic client.
var (
	ApplicationGVR     = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applications"}
	HelmChartGVR       = schema.GroupVersionResource{Group: "helm.cattle.io", Version: "v1", Resource: "helmcharts"}
	HelmChartConfigGVR = schema.GroupVersionResource{Group: "helm.cattle.io", Version: "v1", Resource: "helmchartconfigs"}
	CertificateGVR     = schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}
	HTTPRouteGVR       = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "httproutes"}
	TLSRouteGVR        = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1alpha2", Resource: "tlsroutes"}
)

// Labels the deployer puts on what it installs.
const (
	LabelInstalledBy = "officina-sdv.github.io/installed-by"
	LabelStage       = "officina-sdv.github.io/stage"
	LabelComponent   = "officina-sdv.github.io/component"
	InstalledByValue = "officina-bootloader"
)

// Kube is the run's access to the cluster.
type Kube struct {
	Core    kubernetes.Interface
	Dynamic dynamic.Interface
	// REST is the client configuration, needed for pod exec; nil with fakes.
	REST *rest.Config
}

// NewKube builds the cluster clients from the run's kubeconfig. Without a
// kubeconfig, or when it cannot be loaded, the cluster is unreachable.
func NewKube(env *checks.Env) (*Kube, error) {
	if env == nil || env.Kube.Kubeconfig == "" {
		return nil, checks.Unreachable("Kubernetes API", errors.New("no cluster credential for this run"))
	}
	cfg, err := clientcmd.BuildConfigFromFlags(env.Kube.Server, env.Kube.Kubeconfig)
	if err != nil {
		return nil, checks.Unreachable("Kubernetes API", err)
	}
	core, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, checks.Unreachable("Kubernetes API", err)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, checks.Unreachable("Kubernetes API", err)
	}
	k := &Kube{Core: core, Dynamic: dyn, REST: cfg}
	if _, err := core.Discovery().ServerVersion(); err != nil {
		return nil, checks.Unreachable("Kubernetes API", err)
	}
	return k, nil
}

// List lists custom resources; ns "" lists every namespace.
func (k *Kube) List(ctx context.Context, gvr schema.GroupVersionResource, ns string) ([]unstructured.Unstructured, error) {
	l, err := k.Dynamic.Resource(gvr).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", gvr.Resource, err)
	}
	return l.Items, nil
}

// Names returns "<namespace>/<name>" of every object of a resource.
func (k *Kube) Names(ctx context.Context, gvr schema.GroupVersionResource) ([]string, error) {
	items, err := k.List(ctx, gvr, "")
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, i := range items {
		out = append(out, i.GetNamespace()+"/"+i.GetName())
	}
	return out, nil
}

// Pods lists the pods of a namespace ("" for every namespace).
func (k *Kube) Pods(ctx context.Context, ns string) ([]corev1.Pod, error) {
	l, err := k.Core.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	return l.Items, nil
}

// Exec runs a command in a pod's container and returns its output.
func (k *Kube) Exec(ctx context.Context, ns, pod, container string, command []string) (stdout, stderr []byte, err error) {
	if k.REST == nil {
		return nil, nil, errors.New("pod exec needs a REST configuration")
	}
	req := k.Core.CoreV1().RESTClient().Post().Resource("pods").Namespace(ns).Name(pod).SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{Container: container, Command: command, Stdout: true, Stderr: true}, scheme.ParameterCodec)
	exec, err := remotecommand.NewSPDYExecutor(k.REST, "POST", req.URL())
	if err != nil {
		return nil, nil, err
	}
	var out, errOut bytes.Buffer
	err = exec.StreamWithContext(ctx, remotecommand.StreamOptions{Stdout: &out, Stderr: &errOut})
	return out.Bytes(), errOut.Bytes(), err
}

// NestedString reads a string field of an unstructured object.
func NestedString(o map[string]any, fields ...string) string {
	s, _, _ := unstructured.NestedString(o, fields...)
	return s
}

// NestedInt reads an integer field of an unstructured object.
func NestedInt(o map[string]any, fields ...string) (int64, bool) {
	v, ok, _ := unstructured.NestedFieldNoCopy(o, fields...)
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		return int64(n), true
	}
	return 0, false
}

// NestedSlice reads a list field of an unstructured object.
func NestedSlice(o map[string]any, fields ...string) []any {
	s, _, _ := unstructured.NestedSlice(o, fields...)
	return s
}
