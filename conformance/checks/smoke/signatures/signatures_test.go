// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package signatures

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

const (
	repoRoot = "../../../.."
	mirror   = "harbor.lab1.example.org/officina-mirror"
)

func digest(c byte) string { return "sha256:" + strings.Repeat(string(c), 64) }

func runningPod(ns, name, image, d string, phase corev1.PodPhase) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: image + "@" + d}}},
		Status:     corev1.PodStatus{Phase: phase, ContainerStatuses: []corev1.ContainerStatus{{Name: "c", ImageID: image + "@" + d}}},
	}
}

type fakeSource struct {
	pods     []corev1.Pod
	signed   map[string]bool
	refused  bool
	stored   *StoredRecord
	verified bool
	refs     []string
}

func (f *fakeSource) Pods(context.Context) ([]corev1.Pod, error)         { return f.pods, nil }
func (f *fakeSource) Signed(_ context.Context, ref string) (bool, error) { return f.signed[ref], nil }
func (f *fakeSource) DryRunUnsigned(context.Context) (bool, string, error) {
	if f.refused {
		return true, "admission webhook denied the request: image is not signed", nil
	}
	return false, "", nil
}
func (f *fakeSource) StoredRecord(context.Context) (*StoredRecord, error) { return f.stored, nil }
func (f *fakeSource) Verify(_ context.Context, _, ref string) (bool, error) {
	f.refs = append(f.refs, ref)
	return f.verified, nil
}

func lab(t *testing.T) (*fakeSource, Input) {
	t.Helper()
	exc, err := labkit.LoadBootstrapExceptions(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	key, fp := testKey(t)
	f := &fakeSource{
		pods: []corev1.Pod{
			runningPod("kube-system", "cilium-x", mirror+"/cilium", digest('1'), corev1.PodRunning),
			runningPod("kube-system", "coredns-x", mirror+"/coredns", digest('2'), corev1.PodRunning),
			runningPod("kube-system", "etcd-node1", "docker.io/rancher/hardened-etcd", digest('3'), corev1.PodRunning),
			runningPod("kube-system", "helm-install-rke2-runtimeclasses-x", "docker.io/rancher/klipper-helm", digest('4'), corev1.PodSucceeded),
			runningPod("keycloak", "keycloak-0", mirror+"/keycloak", digest('5'), corev1.PodRunning),
		},
		signed:   map[string]bool{mirror + "/cilium@" + digest('1'): true, mirror + "/coredns@" + digest('2'): true, mirror + "/keycloak@" + digest('5'): true},
		refused:  true,
		stored:   &StoredRecord{Key: "records/lab1/2026/10/01M5.json", Header: Header{SigningPublicKey: key, SigningKeyFingerprint: fp}},
		verified: true,
	}
	return f, Input{Mirror: mirror, Exceptions: exc, Current: &Header{SigningPublicKey: key, SigningKeyFingerprint: fp}}
}

func evaluate(t *testing.T, f *fakeSource, in Input) checks.Report {
	t.Helper()
	rep, err := Evaluate(context.Background(), f, in)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestSignedLabPasses(t *testing.T) {
	f, in := lab(t)
	rep := evaluate(t, f, in)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	v := rep.Details["independentVerification"].(Verification)
	// Images are sorted by namespace; the first signed mirror image is verified.
	want := mirror + "/keycloak@" + digest('5')
	if !v.Verified || v.KeySource != SourceStoredRecord || v.Image != want || len(f.refs) != 1 || f.refs[0] != want {
		t.Errorf("verification = %+v, cosign refs %v", v, f.refs)
	}
	if imgs := rep.Details["images"].([]Image); len(imgs) != 5 {
		t.Errorf("images = %+v", imgs)
	}
}

// The secret store's image is an exception at the digest the lock pins, with
// its signed audit forwarder beside it.
func TestSecretStoreAtTheLockedDigestPasses(t *testing.T) {
	f, in := lab(t)
	l, err := labkit.LoadLock(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	locked := ""
	for _, c := range l.Components {
		if c.Name == "openbao-image" {
			locked = c.Digest
		}
	}
	p := runningPod("openbao", "openbao-0", "quay.io/openbao/openbao", locked, corev1.PodRunning)
	fwd := mirror + "/fluent/fluent-bit"
	p.Spec.Containers = append(p.Spec.Containers, corev1.Container{Name: "audit-forwarder", Image: fwd + "@" + digest('8')})
	p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, corev1.ContainerStatus{Name: "audit-forwarder", ImageID: fwd + "@" + digest('8')})
	f.pods = append(f.pods, p)
	f.signed[fwd+"@"+digest('8')] = true
	if rep := evaluate(t, f, in); rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
}

func TestFirstInstallUsesCurrentRunKey(t *testing.T) {
	f, in := lab(t)
	f.stored = nil
	rep := evaluate(t, f, in)
	if rep.Verdict != checks.Pass || rep.Details["independentVerification"].(Verification).KeySource != SourceCurrentRun {
		t.Errorf("verdict %s, details %v", rep.Verdict, rep.Details["independentVerification"])
	}
}

func TestSignatureFailures(t *testing.T) {
	cases := map[string]struct {
		change func(*fakeSource, *Input)
		want   string
	}{
		"unsigned image": {func(f *fakeSource, _ *Input) { f.signed[mirror+"/keycloak@"+digest('5')] = false },
			"keycloak@" + digest('5') + " in keycloak is neither signed"},
		"exception image elsewhere": {func(f *fakeSource, _ *Input) {
			f.pods = append(f.pods, runningPod("default", "etcd-copy", "docker.io/rancher/hardened-etcd", digest('3'), corev1.PodRunning))
		}, "hardened-etcd@" + digest('3') + " in default"},
		"add-on from upstream": {func(f *fakeSource, _ *Input) {
			f.pods = append(f.pods, runningPod("kube-system", "metrics-server-x", "registry.k8s.io/metrics-server/metrics-server", digest('6'), corev1.PodRunning))
		}, "add-on image registry.k8s.io/metrics-server/metrics-server"},
		"secret store at an unlocked digest": {func(f *fakeSource, _ *Input) {
			f.pods = append(f.pods, runningPod("openbao", "openbao-0", "quay.io/openbao/openbao", digest('7'), corev1.PodRunning))
		}, "quay.io/openbao/openbao@" + digest('7') + " in openbao is neither signed"},
		"admission accepts unsigned": {func(f *fakeSource, _ *Input) { f.refused = false }, "admission accepted"},
		"verification fails":         {func(f *fakeSource, _ *Input) { f.verified = false }, "independent verification of"},
		"key mismatch": {func(_ *fakeSource, in *Input) {
			k, fp := testKey(t)
			in.Current = &Header{SigningPublicKey: k, SigningKeyFingerprint: fp}
		}, "differs from this run's"},
		"by tag": {func(f *fakeSource, _ *Input) {
			p := runningPod("harbor", "x", "docker.io/goharbor/harbor-core", "", corev1.PodRunning)
			p.Spec.Containers[0].Image, p.Status.ContainerStatuses[0].ImageID = "docker.io/goharbor/harbor-core:v2", ""
			f.pods = append(f.pods, p)
		}, "does not run by digest"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f, in := lab(t)
			c.change(f, &in)
			rep := evaluate(t, f, in)
			if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
				t.Errorf("verdict %s, observations %v, want %q", rep.Verdict, rep.Observations, c.want)
			}
		})
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{RepoRoot: repoRoot}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}
