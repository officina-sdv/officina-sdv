// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package versions

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// labProfileServer is a Kubernetes API that only serves the ConfigMap in
// which stage 2 records the lab's profile and target.
func labProfileServer(t *testing.T, target string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"major":"1","minor":"36","gitVersion":"v1.36.1"}`))
			return
		}
		if r.URL.Path != "/api/v1/namespaces/officina-gateway/configmaps/lab-profile" || target == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"kind": "ConfigMap", "apiVersion": "v1",
			"metadata": map[string]any{"namespace": "officina-gateway", "name": "lab-profile"},
			"data":     map[string]string{"profile": "small", "target": target},
		})
	}))
	t.Cleanup(srv.Close)
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	data := "apiVersion: v1\nkind: Config\nclusters:\n- name: lab\n  cluster:\n    server: " + srv.URL +
		"\ncontexts:\n- name: lab\n  context:\n    cluster: lab\n    user: lab\ncurrent-context: lab\nusers:\n- name: lab\n  user:\n    token: test\n"
	if err := os.WriteFile(kubeconfig, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return kubeconfig
}

// liveManifest is the shape of the deployer's manifest on a kind lab: kind's
// static control-plane pods run their images by tag.
const liveManifest = `{"components":[{"name":"cilium"}],"running":[{}],"deviations":[
	{"namespace":"kube-system","pod":"etcd-officina-poc-control-plane","container":"etcd","image":"registry.k8s.io/etcd:3.6.8-0","reason":"not-by-digest"},
	{"namespace":"kube-system","pod":"kube-apiserver-officina-poc-control-plane","container":"kube-apiserver","image":"registry.k8s.io/kube-apiserver:v1.36.1","reason":"not-by-digest"},
	{"namespace":"kube-system","pod":"kube-controller-manager-officina-poc-control-plane","container":"kube-controller-manager","image":"registry.k8s.io/kube-controller-manager:v1.36.1","reason":"not-by-digest"},
	{"namespace":"kube-system","pod":"kube-scheduler-officina-poc-control-plane","container":"kube-scheduler","image":"registry.k8s.io/kube-scheduler:v1.36.1","reason":"not-by-digest"}]}`

func withManifest(t *testing.T, data string) {
	t.Helper()
	var m Manifest
	if err := json.Unmarshal([]byte(data), &m); err != nil {
		t.Fatal(err)
	}
	saved := NewBuilder
	t.Cleanup(func() { NewBuilder = saved })
	NewBuilder = func(*checks.Env) (Builder, error) {
		return BuilderFunc(func(context.Context) (Manifest, error) { return m, nil }), nil
	}
}

// The deployer's smoke suite leaves the lab's target to the checks, which
// read it from the lab's record: on a kind lab the static control-plane
// deviations do not apply.
func TestDeployerSuiteReadsTheTargetFromTheLab(t *testing.T) {
	withManifest(t, liveManifest)
	env := &checks.Env{
		Lab:  checks.Lab{Name: "poc", DNSZone: "poc.example.org", Profile: "small"},
		Kube: checks.KubeCredential{Kubeconfig: labProfileServer(t, "kind")},
	}
	rep, err := Check.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v, want pass on a kind lab", rep.Verdict, rep.Observations)
	}
	if _, ok := rep.Details["notApplicable"]; !ok {
		t.Errorf("no notApplicable part reported on a kind lab: %v", rep.Details)
	}

	// A lab recorded on servers, or without the record, keeps every part.
	for _, target := range []string{"servers", ""} {
		env.Kube.Kubeconfig = labProfileServer(t, target)
		rep, err = Check.Run(context.Background(), env)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "kube-system/etcd-officina-poc-control-plane") {
			t.Errorf("target %q: verdict %s: %v, want the static control-plane deviations to fail", target, rep.Verdict, rep.Observations)
		}
	}
}
