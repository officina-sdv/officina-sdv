// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"os"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

func rootCA(data string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-root-ca.crt"},
		Data: map[string]string{"ca.crt": data}}
}

// The object store's STS fetches the service-account issuer's keys from the
// API server and the identity provider's keys from keycloak.<zone>, both over
// TLS: the gateway, whose CA bundle replaces its trusted certificates, must
// trust the cluster CA and the lab CA. The deployer writes both into the
// Secret the object store names as its CA bundle, before the GitOps engine
// creates the object store: in rook-ceph, created when missing, and updated
// when either CA changed.
func TestIssuerCABundleFollowsTheClusterCA(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewClientset(rootCA("cluster-ca-1\n"))
	lab := []byte("lab-ca-1\n")
	changed, err := stages.EnsureIssuerCABundle(ctx, kube, lab)
	if err != nil || !changed {
		t.Fatalf("first run: changed %v, %v", changed, err)
	}
	if _, err := kube.CoreV1().Namespaces().Get(ctx, "rook-ceph", metav1.GetOptions{}); err != nil {
		t.Errorf("namespace rook-ceph: %v", err)
	}
	sec, err := kube.CoreV1().Secrets("rook-ceph").Get(ctx, stages.IssuerCABundleSecret, metav1.GetOptions{})
	if err != nil || string(sec.Data["cabundle"]) != "cluster-ca-1\nlab-ca-1\n" {
		t.Fatalf("CA bundle %+v, %v", sec, err)
	}

	// Unchanged: nothing written.
	kube.ClearActions()
	if changed, err := stages.EnsureIssuerCABundle(ctx, kube, lab); err != nil || changed {
		t.Errorf("second run: changed %v, %v", changed, err)
	}
	for _, a := range kube.Actions() {
		if a.GetVerb() != "get" {
			t.Errorf("unchanged CA: %s %s", a.GetVerb(), a.GetResource().Resource)
		}
	}

	// The cluster CA changed (a renewed bundle): the Secret follows.
	if _, err := kube.CoreV1().ConfigMaps("kube-system").Update(ctx, rootCA("cluster-ca-2\n"), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if changed, err := stages.EnsureIssuerCABundle(ctx, kube, lab); err != nil || !changed {
		t.Errorf("renewed CA: changed %v, %v", changed, err)
	}
	sec, _ = kube.CoreV1().Secrets("rook-ceph").Get(ctx, stages.IssuerCABundleSecret, metav1.GetOptions{})
	if string(sec.Data["cabundle"]) != "cluster-ca-2\nlab-ca-1\n" {
		t.Errorf("CA bundle %q after the renewal", sec.Data["cabundle"])
	}

	// The lab CA changed, given without a final newline: the Secret follows.
	if changed, err := stages.EnsureIssuerCABundle(ctx, kube, []byte("lab-ca-2")); err != nil || !changed {
		t.Errorf("new lab CA: changed %v, %v", changed, err)
	}
	sec, _ = kube.CoreV1().Secrets("rook-ceph").Get(ctx, stages.IssuerCABundleSecret, metav1.GetOptions{})
	if string(sec.Data["cabundle"]) != "cluster-ca-2\nlab-ca-2\n" {
		t.Errorf("CA bundle %q after the new lab CA", sec.Data["cabundle"])
	}

	// No cluster CA published, or no lab CA: refused.
	if _, err := stages.EnsureIssuerCABundle(ctx, fake.NewClientset(), lab); err == nil {
		t.Error("no kube-root-ca.crt: no error")
	}
	if _, err := stages.EnsureIssuerCABundle(ctx, kube, []byte(" \n")); err == nil {
		t.Error("empty lab CA: no error")
	}
}

func gatewayPod(name string, labels map[string]string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "rook-ceph", Name: name, Labels: labels}}
}

func podNames(t *testing.T, kube *fake.Clientset) []string {
	t.Helper()
	pods, err := kube.CoreV1().Pods("rook-ceph").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range pods.Items {
		out = append(out, p.Name)
	}
	slices.Sort(out)
	return out
}

// A running gateway keeps the CA bundle it loaded: a rewritten bundle reaches
// it only through a new pod. When the deployer changes the bundle, it deletes
// the object store's gateway pods (their Deployment, owned by the storage
// operator, starts new ones that load the new bundle); an unchanged bundle
// restarts nothing, and no other pod of rook-ceph is touched.
func TestAChangedIssuerCABundleRestartsTheGateways(t *testing.T) {
	ctx := context.Background()
	rgw := map[string]string{"app": "rook-ceph-rgw"}
	kube := fake.NewClientset(rootCA("cluster-ca-1\n"),
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "rook-ceph", Name: stages.IssuerCABundleSecret},
			Data: map[string][]byte{"cabundle": []byte("cluster-ca-1\n")}},
		gatewayPod("rook-ceph-rgw-officina-a-1", rgw), gatewayPod("rook-ceph-rgw-officina-a-2", rgw),
		gatewayPod("rook-ceph-osd-0", map[string]string{"app": "rook-ceph-osd"}))

	// Unchanged bundle: every pod stays.
	lab := []byte("lab-ca-1\n")
	if _, err := kube.CoreV1().Secrets("rook-ceph").Update(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "rook-ceph", Name: stages.IssuerCABundleSecret},
		Data:       map[string][]byte{"cabundle": []byte("cluster-ca-1\nlab-ca-1\n")},
	}, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if changed, err := stages.EnsureIssuerCABundle(ctx, kube, lab); err != nil || changed {
		t.Fatalf("unchanged bundle: changed %v, %v", changed, err)
	}
	if got := podNames(t, kube); len(got) != 3 {
		t.Errorf("unchanged bundle: pods %v, want all three", got)
	}

	// The lab CA changed: the bundle is rewritten and the gateways restart.
	if changed, err := stages.EnsureIssuerCABundle(ctx, kube, []byte("lab-ca-2\n")); err != nil || !changed {
		t.Fatalf("new lab CA: changed %v, %v", changed, err)
	}
	if got := podNames(t, kube); !slices.Equal(got, []string{"rook-ceph-osd-0"}) {
		t.Errorf("after the new bundle: pods %v, want only the non-gateway pod", got)
	}
}

// The object-store chart names the same Secret as the gateway's CA bundle.
func TestObjectStoreNamesTheIssuerCABundle(t *testing.T) {
	data, err := os.ReadFile("../../../charts/platform/object-store/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ObjectStore struct {
			IssuerCABundleSecret string `json:"issuerCABundleSecret"`
		} `json:"objectStore"`
	}
	if err := yaml.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if v.ObjectStore.IssuerCABundleSecret != stages.IssuerCABundleSecret {
		t.Errorf("objectStore.issuerCABundleSecret %q, want %q", v.ObjectStore.IssuerCABundleSecret, stages.IssuerCABundleSecret)
	}
}
