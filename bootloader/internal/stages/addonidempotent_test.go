// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// createdCluster marks the fixture's cluster as created by an earlier run.
func createdCluster(t *testing.T, f *existingClusterFixture) {
	t.Helper()
	if _, err := f.stage.State.RecordPlan("lab0", true); err != nil {
		t.Fatal(err)
	}
	if err := f.stage.State.MarkClusterCreated("lab0"); err != nil {
		t.Fatal(err)
	}
}

// diffOnly returns a live diff that differs for the add-on manifests that
// contain one of the given markers and is empty for every other.
func diffOnly(markers ...string) func(context.Context, []byte) ([]byte, error) {
	return func(_ context.Context, manifest []byte) ([]byte, error) {
		for _, m := range markers {
			if bytes.Contains(manifest, []byte(m)) {
				return []byte("diff -u -N /tmp/LIVE/x /tmp/MERGED/x\n-old\n+new\n"), nil
			}
		}
		return nil, nil
	}
}

func addonChanges(t *testing.T, changes []planner.InfraChange) []string {
	t.Helper()
	var out []string
	for _, c := range changes {
		if !strings.HasPrefix(c.Resource, "addon/") {
			continue
		}
		if c.Reason == "" {
			t.Errorf("change %+v has no reason", c)
		}
		out = append(out, c.Resource+" "+c.Action)
	}
	return out
}

// On a cluster that an earlier run created, stage 1 lists and applies only
// the add-ons whose rendering differs from the cluster: an unchanged lab has
// no stage-1 change and nothing is re-applied.
func TestExistingClusterStage1ChangesOnlyWhatDiffers(t *testing.T) {
	f := newExistingClusterFixture(t)
	createdCluster(t, f)
	f.stage.Diff = diffOnly("name: coredns")
	changes, err := f.stage.Changes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := addonChanges(t, changes), []string{"addon/coredns " + planner.ActionUpdate}; !slices.Equal(got, want) {
		t.Errorf("add-on changes %v, want %v", got, want)
	}
	if err := f.stage.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	var applied []string
	for _, m := range f.applier.applied {
		if bytes.Contains(m, []byte("kind: StorageClass")) {
			continue // the unseal key volumes
		}
		applied = append(applied, string(m))
	}
	if len(applied) != 1 || !strings.Contains(applied[0], "name: coredns") {
		t.Errorf("applied %q, want only the coredns add-on", applied)
	}

	// Nothing differs: no change, nothing applied.
	f = newExistingClusterFixture(t)
	createdCluster(t, f)
	f.stage.Diff = diffOnly()
	changes, err = f.stage.Changes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := addonChanges(t, changes); len(got) != 0 {
		t.Errorf("unchanged lab: add-on changes %v, want none", got)
	}
	if err := f.stage.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, m := range f.applier.applied {
		if !bytes.Contains(m, []byte("kind: StorageClass")) {
			t.Errorf("unchanged lab: applied %q", m)
		}
	}
}

// Without a live diff (no credential yet) every add-on of a created cluster
// is listed as an update, with its reason; a failing diff stops the stage.
func TestExistingClusterStage1WithoutALiveDiff(t *testing.T) {
	f := newExistingClusterFixture(t)
	createdCluster(t, f)
	changes, err := f.stage.Changes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := addonChanges(t, changes); len(got) != 4 {
		t.Errorf("add-on changes %v, want all four", got)
	}
	f.stage.Diff = func(context.Context, []byte) ([]byte, error) { return nil, stages.ErrNoLiveDiff }
	if changes, err = f.stage.Changes(context.Background()); err != nil || len(addonChanges(t, changes)) != 4 {
		t.Errorf("no credential to compare: changes %v %v, want all four", changes, err)
	}
	f.stage.Diff = func(context.Context, []byte) ([]byte, error) { return nil, errors.New("diff refused") }
	if _, err := f.stage.Changes(context.Background()); err == nil || !strings.Contains(err.Error(), "diff refused") {
		t.Errorf("Changes with a failing diff: %v", err)
	}
}

// On servers, stage 1 of an installed lab re-applies the add-ons with the
// references the cluster runs (the lab mirror after stage 3), not with the
// upstream ones that stage 3 would then re-point again.
func TestStage1KeepsTheAddonsOnTheMirror(t *testing.T) {
	ans := &stage1Ansible{check: []byte(`{"plays": [], "stats": {}}`)}
	s1, app, _ := newStage1(t, ans, readyCluster(3, 3))
	host := "harbor.lab1.example.org"
	s1.AddonMirror = func(context.Context, kubernetes.Interface) (stages.RunningMirror, error) {
		return stages.RunningMirror{Host: host}, nil
	}
	if err := s1.Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}}); err != nil {
		t.Fatal(err)
	}
	if len(app.applied) == 0 {
		t.Fatal("nothing applied")
	}
	for _, m := range app.applied {
		for _, img := range manifestImages(t, m) {
			if !strings.HasPrefix(img, host+"/officina-mirror/") {
				t.Errorf("applied image %s, want the lab mirror", img)
			}
		}
	}
}

// The add-ons are rendered with the references the cluster runs: the lab
// mirror once stage 3 re-pointed them (Cilium's agent names the mirror), the
// upstream references before that and without a cluster.
func TestCurrentAddonMirror(t *testing.T) {
	cfg := existingClusterConfig(t)
	host := stages.MirrorHost(cfg)
	ds := func(image string) *appsv1.DaemonSet {
		return &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cilium"},
			Spec: appsv1.DaemonSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
				InitContainers: []corev1.Container{{Name: "config", Image: image}},
				Containers:     []corev1.Container{{Name: "cilium-agent", Image: image}},
			}}}}
	}
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		kube *fake.Clientset
		want string
	}{
		{"re-pointed", fake.NewClientset(ds(host + "/officina-mirror/cilium/cilium@sha256:" + strings.Repeat("a", 64))), host},
		{"upstream", fake.NewClientset(ds("quay.io/cilium/cilium@sha256:" + strings.Repeat("a", 64))), ""},
		{"no cilium yet", fake.NewClientset(), ""},
	} {
		got, err := stages.CurrentAddonMirror(ctx, tc.kube, cfg)
		if err != nil || got.Host != tc.want {
			t.Errorf("%s: %+v %v, want host %q", tc.name, got, err, tc.want)
		}
	}
	if got, err := stages.CurrentAddonMirror(ctx, nil, cfg); err != nil || got.Host != "" {
		t.Errorf("no cluster: %+v %v", got, err)
	}
}

// mirroredAddons is a cluster whose add-on workloads run the given images.
func mirroredAddons(agent, operator, coredns, metrics string) *fake.Clientset {
	pod := func(image string) corev1.PodTemplateSpec {
		return corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: image}}}}
	}
	return fake.NewClientset(
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cilium"}, Spec: appsv1.DaemonSetSpec{Template: pod(agent)}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cilium-operator"}, Spec: appsv1.DeploymentSpec{Template: pod(operator)}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "coredns"}, Spec: appsv1.DeploymentSpec{Template: pod(coredns)}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "metrics-server"}, Spec: appsv1.DeploymentSpec{Template: pod(metrics)}},
	)
}

// When the lock moves an add-on image to a new digest on a lab whose add-ons
// run from the lab mirror, stage 1 renders that image with its upstream
// reference: the mirror receives the new digest only in stage 3, after stage
// 1, and a mirror reference that does not exist yet would never pull (Harbor
// itself needs the network the add-ons provide). Every image whose locked
// digest the cluster already runs from the mirror keeps its mirror
// reference, so an unchanged lab still has nothing to re-apply.
func TestBumpedAddonImageStaysUpstreamUntilMirrored(t *testing.T) {
	cfg := existingClusterConfig(t)
	host := stages.MirrorHost(cfg)
	m := host + "/officina-mirror/"
	sha := func(c string) string { return "@sha256:" + strings.Repeat(c, 64) }
	ctx := context.Background()
	render := func(kube kubernetes.Interface) []string {
		t.Helper()
		running, err := stages.CurrentAddonMirror(ctx, kube, cfg)
		if err != nil {
			t.Fatal(err)
		}
		o := running.On(addonOptions(t, ""))
		rendered, err := stages.RenderAddons(o)
		if err != nil {
			t.Fatal(err)
		}
		var images []string
		for _, r := range rendered {
			images = append(images, r.Images...)
		}
		slices.Sort(images)
		return slices.Compact(images)
	}

	// The lab runs the operator at the digest of the previous lock (a running
	// reference may carry a tag before its digest).
	bumped := render(mirroredAddons(m+"cilium/cilium"+sha("1"), m+"cilium/operator-generic"+sha("9"),
		m+"coredns/coredns:1.12.4"+sha("3"), m+"metrics-server/metrics-server:v0.8.0"+sha("4")))
	want := []string{
		m + "cilium/cilium" + sha("1"),
		m + "coredns/coredns" + sha("3"),
		m + "metrics-server/metrics-server" + sha("4"),
		"quay.io/cilium/operator-generic" + sha("2"),
	}
	if !slices.Equal(bumped, want) {
		t.Errorf("bumped operator: rendered %v, want %v", bumped, want)
	}

	// Unchanged lab: every image stays on the mirror.
	unchanged := render(mirroredAddons(m+"cilium/cilium"+sha("1"), m+"cilium/operator-generic"+sha("2"),
		m+"coredns/coredns:1.12.4"+sha("3"), m+"metrics-server/metrics-server:v0.8.0"+sha("4")))
	for _, img := range unchanged {
		if !strings.HasPrefix(img, m) {
			t.Errorf("unchanged lab: rendered %s, want the lab mirror", img)
		}
	}

	// An image still running upstream (the re-point did not reach it) is
	// not taken from the mirror either.
	partial := render(mirroredAddons(m+"cilium/cilium"+sha("1"), m+"cilium/operator-generic"+sha("2"),
		"docker.io/coredns/coredns:1.12.4"+sha("3"), m+"metrics-server/metrics-server:v0.8.0"+sha("4")))
	if !slices.Contains(partial, "docker.io/coredns/coredns"+sha("3")) {
		t.Errorf("coredns still upstream: rendered %v", partial)
	}

	// Fresh lab: nothing runs yet, everything upstream.
	for _, img := range render(fake.NewClientset()) {
		if strings.HasPrefix(img, host) {
			t.Errorf("fresh lab: rendered %s", img)
		}
	}
}

// Stage 1 of an installed, mirrored lab whose lock bumped an add-on applies
// the bumped image upstream and keeps the others on the mirror.
func TestStage1AppliesABumpedAddonUpstream(t *testing.T) {
	ans := &stage1Ansible{check: []byte(`{"plays": [], "stats": {}}`)}
	s1, app, _ := newStage1(t, ans, readyCluster(3, 3))
	m := stages.MirrorHost(s1.Config) + "/officina-mirror/"
	sha := func(c string) string { return "@sha256:" + strings.Repeat(c, 64) }
	s1.AddonMirror = func(ctx context.Context, _ kubernetes.Interface) (stages.RunningMirror, error) {
		kube := mirroredAddons(m+"cilium/cilium"+sha("1"), m+"cilium/operator-generic"+sha("9"),
			m+"coredns/coredns:1.12.4"+sha("3"), m+"metrics-server/metrics-server:v0.8.0"+sha("4"))
		return stages.CurrentAddonMirror(ctx, kube, s1.Config)
	}
	if err := s1.Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}}); err != nil {
		t.Fatal(err)
	}
	var images []string
	for _, a := range app.applied {
		images = append(images, manifestImages(t, a)...)
	}
	if !slices.Contains(images, "quay.io/cilium/operator-generic"+sha("2")) || !slices.Contains(images, m+"cilium/cilium"+sha("1")) {
		t.Errorf("applied images %v, want the bumped operator upstream and the agent on the mirror", images)
	}
	for _, img := range images {
		if strings.Contains(img, sha("9")) || img == m+"cilium/operator-generic"+sha("2") {
			t.Errorf("applied %s: a mirror reference the mirror does not hold yet, or the old digest", img)
		}
	}
}
