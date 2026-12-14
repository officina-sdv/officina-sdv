// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type versionsDoc struct {
	Components []struct {
		Name, Kind, Version, Digest string
	} `json:"components"`
	Deviations []struct {
		Image, Reason string
	} `json:"deviations"`
}

func addPod(t *testing.T, e *labEnv, ns, name, image, imageID string) {
	t.Helper()
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "main", Image: image}}},
		Status:     corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: "main", Image: image, ImageID: imageID}}},
	}
	if _, err := e.kube.CoreV1().Pods(ns).Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	e.kube.ClearActions()
}

func versionsEnv(t *testing.T) *labEnv {
	t.Helper()
	repoLayout(t)
	e := newLabEnv(t, "zero-change", false)
	publishSigningKey(t, e)
	e.kube.ClearActions()
	return e
}

// versions prints the component manifest: every locked component with its
// version and digest, the deployer itself, and no deviation on a lab that
// runs only what the lock pins. It reads only.
func TestVersionsListsTheManifest(t *testing.T) {
	for _, role := range []string{"officina-admin", "officina-auditor"} {
		t.Run(role, func(t *testing.T) {
			e := versionsEnv(t)
			e.signInRoles = []string{role}
			r := e.run("versions", "--output", "json")
			if r.code != exitOK {
				t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
			}
			var doc versionsDoc
			if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil {
				t.Fatalf("output is not one JSON document: %v\n%s", err, r.stdout)
			}
			kinds := map[string]bool{}
			names := map[string]bool{}
			for _, c := range doc.Components {
				kinds[c.Kind], names[c.Name] = true, true
			}
			if !names["officina-bootloader"] || !kinds["chart"] || !kinds["binary"] || !kinds["image"] {
				t.Errorf("components lack the deployer, charts, binaries or images: kinds %v", kinds)
			}
			if len(doc.Deviations) != 0 {
				t.Errorf("deviations %v", doc.Deviations)
			}
			if w := e.kubeWrites(); len(w) != 0 {
				t.Errorf("versions wrote %s", describe(w[0]))
			}
			e.requireNoServerWrite()
			e.requirePendingRecordKept()
			text := e.run("versions")
			if text.code != exitOK || !strings.Contains(text.stdout, "officina-bootloader") || !strings.Contains(text.stdout, "0 deviation") {
				t.Errorf("text output (exit %d):\n%s", text.code, text.stdout)
			}
		})
	}
}

// A container by tag, an image not in the lock and a digest that is not
// the locked one are deviations, and versions exits 5.
func TestVersionsReportsDeviations(t *testing.T) {
	e := versionsEnv(t)
	addPod(t, e, "default", "by-tag", "docker.io/library/nginx:latest", "docker.io/library/nginx@sha256:"+strings.Repeat("1", 64))
	r := e.run("versions", "--output", "json")
	if r.code != exitSmokeOrDeviation {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitSmokeOrDeviation, r.stderr)
	}
	var doc versionsDoc
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range doc.Deviations {
		if strings.Contains(d.Image, "nginx") {
			found = true
		}
	}
	if !found {
		t.Errorf("deviations %v lack the container by tag", doc.Deviations)
	}
	if text := e.run("versions"); !strings.Contains(text.stdout, "deviation") || !strings.Contains(text.stdout, "nginx") {
		t.Errorf("text output:\n%s", text.stdout)
	}
}

func TestVersionsRefusedForViewer(t *testing.T) {
	e := versionsEnv(t)
	e.signInRoles = []string{"officina-viewer"}
	if r := e.run("versions"); r.code != exitNotAuthorised || strings.Contains(r.stdout, "officina-bootloader") {
		t.Errorf("viewer: exit %d stdout %s", r.code, r.stdout)
	}
}
