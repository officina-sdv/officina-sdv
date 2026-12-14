// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"context"
	cryptotls "crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

type kubeCluster struct{ k *labkit.Kube }

// RouteHostnames returns the host names of every Gateway route.
func (c kubeCluster) RouteHostnames(ctx context.Context) ([]string, error) {
	var out []string
	for _, gvr := range []schema.GroupVersionResource{labkit.HTTPRouteGVR, labkit.TLSRouteGVR} {
		items, err := c.k.List(ctx, gvr, "")
		if err != nil {
			if gvr == labkit.TLSRouteGVR {
				continue // the experimental TLSRoute API is optional
			}
			return nil, err
		}
		for _, i := range items {
			for _, h := range labkit.NestedSlice(i.Object, "spec", "hostnames") {
				if s, ok := h.(string); ok {
					out = append(out, s)
				}
			}
		}
	}
	return out, nil
}

// Certificates returns every cert-manager Certificate.
func (c kubeCluster) Certificates(ctx context.Context) ([]Certificate, error) {
	items, err := c.k.List(ctx, labkit.CertificateGVR, "")
	if err != nil {
		return nil, err
	}
	out := []Certificate{}
	for _, i := range items {
		pct, _ := labkit.NestedInt(i.Object, "spec", "renewBeforePercentage")
		ready := false
		for _, cond := range labkit.NestedSlice(i.Object, "status", "conditions") {
			m, ok := cond.(map[string]any)
			if ok && m["type"] == "Ready" && m["status"] == "True" {
				ready = true
			}
		}
		spec, _ := i.Object["spec"].(map[string]any)
		_, before := spec["renewBefore"]
		_, percentage := spec["renewBeforePercentage"]
		_, renewal := spec["renewal"]
		out = append(out, Certificate{Name: i.GetNamespace() + "/" + i.GetName(), RenewBeforePercentage: int(pct),
			DefaultRenewal: !before && !percentage && !renewal, Ready: ready})
	}
	return out, nil
}

// ClusterCA reads the cluster CA bundle published as kube-root-ca.crt.
func (c kubeCluster) ClusterCA(ctx context.Context) (*x509.CertPool, error) {
	cm, err := c.k.Core.CoreV1().ConfigMaps("kube-system").Get(ctx, "kube-root-ca.crt", metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(cm.Data["ca.crt"])) {
		return nil, errors.New("kube-root-ca.crt holds no certificate")
	}
	return pool, nil
}

func newPlainClient() http.Client {
	return http.Client{Timeout: 10 * time.Second}
}

func newInsecureClient() http.Client {
	return http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &cryptotls.Config{
			MinVersion:         cryptotls.VersionTLS12,
			InsecureSkipVerify: true, //nolint:gosec // only the status of an unauthenticated request is read
		}},
	}
}
