// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight_test

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/preflight"
)

// Stage 2 installs the locked local-path-provisioner in a namespace of the
// same name as kind's default storage, labelled as the deployer's. On a
// cluster where stage 2 has run (a resumed or repeated apply), that
// namespace is the deployer's own and does not block; kind's, without the
// deployer's label, still does.
func TestExistingClusterAcceptsItsOwnLocalPathNamespace(t *testing.T) {
	own := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "local-path-storage", Labels: map[string]string{
		"officina-sdv.github.io/installed-by": "officina-bootloader",
		"officina-sdv.github.io/stage":        "stage2",
	}}}
	l := newLab(t)
	data, err := os.ReadFile("../../../conformance/testdata/config/valid/lab-existing-cluster.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if l.cfg, err = config.Load(data, config.Defaults{GitRevision: strings.Repeat("a", 40)}); err != nil {
		t.Fatal(err)
	}
	l.place(l.fx.SSHKey, "run/secrets/officina/kubeconfig", 0o600)
	l.resolver = fakeResolver{}
	for _, n := range append(slices.Clone(preflight.HostLabels), "officina-wildcard-probe") {
		l.resolver[n+".lab0.example.org"] = []string{"192.0.2.20"}
	}
	rep, err := preflight.Run(context.Background(), preflight.Options{
		Config:          l.cfg,
		Profile:         loadProfile(t, "small"),
		Transport:       l.ssh,
		Cluster:         fake.NewClientset(append(clusterObjects(t, "kind-ok"), own)...),
		KubernetesMinor: lockedMinor,
		Resolver:        l.resolver,
		Now:             func() time.Time { return now },
		FileRoot:        l.root,
		StateDir:        l.stateDir,
	})
	if err != nil {
		t.Fatalf("preflight: %v", err)
	}
	requireVerdict(t, rep, preflight.NameExistingCluster, preflight.Pass)
	if b, ok := blocker(rep, preflight.NameExistingCluster); ok {
		t.Errorf("the deployer's own local-path-storage namespace blocks apply: %+v", b)
	}
}
