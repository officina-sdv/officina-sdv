// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package versions

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

var kindLab = checks.Lab{Name: "lab0", Profile: "small", Target: checks.TargetKind}

// staticControlPlane are the deviations the static control-plane pods of a
// kind cluster cause: their images come from the locked kind node image.
func staticControlPlane() []Deviation {
	var out []Deviation
	for _, n := range []string{"etcd", "kube-apiserver", "kube-controller-manager", "kube-scheduler"} {
		out = append(out, Deviation{Reason: "not-in-lock", Image: "registry.k8s.io/" + n + ":v1.36.1", Pod: "kube-system/" + n + "-officina-lab0-control-plane"})
	}
	return out
}

func TestExistingClusterStaticControlPlaneIsNotApplicable(t *testing.T) {
	rep, err := EvaluateLab(context.Background(), fixed(manifest(staticControlPlane()...)), clock(10*time.Second), kindLab)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	want := []checks.NotApplicablePart{{Part: "static-control-plane", Reason: checks.ReasonExistingCluster}}
	if !reflect.DeepEqual(rep.Details["notApplicable"], want) {
		t.Errorf("notApplicable %v, want %v", rep.Details["notApplicable"], want)
	}
}

// The deployer's manifest names a deviation's namespace and pod in two
// fields; kind's static control-plane pods run their images by tag.
func TestExistingClusterStaticControlPlaneFromTheManifest(t *testing.T) {
	data := []byte(`{"components":[{"name":"cilium"}],"deviations":[
		{"namespace":"kube-system","pod":"etcd-officina-lab0-control-plane","container":"etcd","image":"registry.k8s.io/etcd:3.6.6-0","reason":"not-by-digest"},
		{"namespace":"kube-system","pod":"kube-apiserver-officina-lab0-control-plane","container":"kube-apiserver","image":"registry.k8s.io/kube-apiserver:v1.36.1","reason":"not-by-digest"}]}`)
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	b := BuilderFunc(func(context.Context) (Manifest, error) { return m, nil })
	rep, err := EvaluateLab(context.Background(), b, clock(time.Second), kindLab)
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s err %v: %v", rep.Verdict, err, rep.Observations)
	}
	// The same pod name in another namespace still fails.
	m.Deviations[0].Namespace = "keycloak"
	rep, _ = EvaluateLab(context.Background(), b, clock(time.Second), kindLab)
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "keycloak/etcd-officina-lab0-control-plane") {
		t.Fatalf("verdict %s: %v, want a failure naming keycloak/etcd-officina-lab0-control-plane", rep.Verdict, rep.Observations)
	}
}

func TestExistingClusterOtherDeviationsStillFail(t *testing.T) {
	devs := append(staticControlPlane(), Deviation{Reason: "not-by-digest", Image: "x:latest", Pod: "keycloak/keycloak-0"})
	rep, err := EvaluateLab(context.Background(), fixed(manifest(devs...)), clock(time.Second), kindLab)
	if err != nil || rep.Verdict != checks.Fail {
		t.Fatalf("verdict %s err %v, want fail", rep.Verdict, err)
	}
	// The time limit applies at level 0 as everywhere.
	rep, _ = EvaluateLab(context.Background(), fixed(manifest()), clock(MaxDuration), kindLab)
	if rep.Verdict != checks.Fail {
		t.Errorf("verdict %s for a slow manifest, want fail", rep.Verdict)
	}
	// On servers, the same deviations fail.
	rep, _ = EvaluateLab(context.Background(), fixed(manifest(staticControlPlane()...)), clock(time.Second),
		checks.Lab{Name: "lab1", Profile: "small", Target: checks.TargetServers})
	if rep.Verdict != checks.Fail {
		t.Errorf("verdict %s on servers, want fail", rep.Verdict)
	}
}
