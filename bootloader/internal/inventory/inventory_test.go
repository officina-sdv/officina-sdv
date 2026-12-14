// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package inventory_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/inventory"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
)

const (
	zone     = "lab1.example.org"
	revision = "0123456789abcdef0123456789abcdef01234567"
	dCeph    = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	dBao     = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	dChart   = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
	dRKE2    = "sha256:5555555555555555555555555555555555555555555555555555555555555555"
	dPinned  = "sha256:9999999999999999999999999999999999999999999999999999999999999999"
	dUnknown = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
)

const lockDoc = `apiVersion: platform.officina-sdv.github.io/v1alpha1
kind: ComponentLock
components:
  - name: ceph
    kind: image
    version: v20.2.4
    source: quay.io/ceph/ceph
    digest: ` + dCeph + `
    licence: LGPL-2.1-or-later
    stage: gitops
    sbom: {path: charts/officina-sdv/sbom/ceph.spdx.json, sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}
  - name: openbao-image
    kind: image
    version: 2.7.2
    source: quay.io/openbao/openbao
    digest: ` + dBao + `
    licence: MPL-2.0
    stage: stage3
    bootstrapException: true
    sbom: {path: charts/officina-sdv/sbom/openbao-image.spdx.json, sha256: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb}
  - name: cert-manager
    kind: chart
    version: v1.21.3
    source: https://charts.jetstack.io
    digest: ` + dChart + `
    licence: Apache-2.0
    stage: stage2
  - name: rke2
    kind: binary
    version: v1.36.5+rke2r1
    source: https://github.com/rancher/rke2/releases/download/v1.36.5%2Brke2r1/rke2.linux-amd64.tar.gz
    digest: ` + dRKE2 + `
    licence: Apache-2.0
    stage: stage1
  - name: go
    kind: toolchain
    version: 1.27.3
    source: https://go.dev/dl/
    licence: BSD-3-Clause
    stage: deployer
`

// pinnedDeployer adds the lock entry of the deployer image, pinned with a
// digest other than the running one.
const pinnedDeployer = `  - name: officina-bootloader
    kind: image
    version: 0.1.0
    source: ghcr.io/officina-sdv/officina-bootloader
    digest: ` + dPinned + `
    licence: Apache-2.0
    stage: deployer
    builtFrom: 89abcdef0123456789abcdef0123456789abcdef
    baseImage: ceph
    sbom: {path: charts/officina-sdv/sbom/officina-bootloader.spdx.json, sha256: cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc}
`

// verifiedIdentity returns a deployer identity verified against an
// in-process registry, the only way to obtain one.
func verifiedIdentity(t *testing.T) buildinfo.Identity {
	t.Helper()
	self := []byte("officina-bootloader test binary")
	sum := sha256.Sum256(self)
	hash := hex.EncodeToString(sum[:])
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	repo := strings.TrimPrefix(srv.URL, "http://") + "/officina-sdv/officina-bootloader"
	img, err := mutate.Config(empty.Image, v1.Config{Labels: map[string]string{
		buildinfo.LabelRevision: revision, buildinfo.LabelBinarySHA256: hash,
	}})
	if err != nil {
		t.Fatal(err)
	}
	ref, err := name.ParseReference(repo + ":test")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	id, err := buildinfo.Verify(context.Background(), buildinfo.Options{
		ImageRef: repo + "@" + d.String(),
		Baked:    buildinfo.Values{VCSRevision: revision, BinarySHA256: hash},
		ReadSelf: func() ([]byte, error) { return self, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func pod(ns, name string, containers map[string][2]string) *corev1.Pod {
	p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
	for c, img := range containers {
		p.Spec.Containers = append(p.Spec.Containers, corev1.Container{Name: c, Image: img[0]})
		p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, corev1.ContainerStatus{Name: c, Image: img[0], ImageID: img[1]})
	}
	return p
}

func mirror(path, digest string) string {
	return "harbor." + zone + "/officina-mirror/" + path + "@" + digest
}

// signatures reports the mirror references that carry a platform signature.
type signatures map[string]bool

func (s signatures) Signed(_ context.Context, ref string) (bool, error) { return s[ref], nil }

func cluster() *fake.Clientset {
	return fake.NewClientset(
		// Signed mirror reference of a locked image.
		pod("rook-ceph", "rook-ceph-mon-a", map[string][2]string{"mon": {mirror("ceph/ceph", dCeph), mirror("ceph/ceph", dCeph)}}),
		// Bootstrap exception: upstream reference by digest, unsigned.
		pod("openbao", "openbao-0", map[string][2]string{"openbao": {"quay.io/openbao/openbao@" + dBao, "quay.io/openbao/openbao@" + dBao}}),
		// By tag.
		pod("default", "tagged", map[string][2]string{"app": {"quay.io/ceph/ceph:v20.2.4", "quay.io/ceph/ceph@" + dCeph}}),
		// By a digest that the lock does not record.
		pod("default", "unknown", map[string][2]string{"app": {"quay.io/example/other@" + dUnknown, "quay.io/example/other@" + dUnknown}}),
		// A locked repository with another digest.
		pod("default", "mismatch", map[string][2]string{"app": {mirror("ceph/ceph", dUnknown), mirror("ceph/ceph", dUnknown)}}),
	)
}

func build(t *testing.T, lockYAML string, sigs signatures) (*inventory.Manifest, buildinfo.Identity) {
	t.Helper()
	l, err := lock.Parse([]byte(lockYAML))
	if err != nil {
		t.Fatal(err)
	}
	id := verifiedIdentity(t)
	m, err := inventory.Build(context.Background(), inventory.Input{
		Lock:            l,
		DNSZone:         zone,
		Identity:        id,
		DeployerVersion: revision,
		Signatures:      sigs,
		Kube:            cluster(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return m, id
}

func component(t *testing.T, m *inventory.Manifest, name string) inventory.Component {
	t.Helper()
	for _, c := range m.Components {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("component %s missing from %+v", name, m.Components)
	return inventory.Component{}
}

func deviation(m *inventory.Manifest, pod, reason string) bool {
	for _, d := range m.Deviations {
		if d.Pod == pod && d.Reason == reason {
			return true
		}
	}
	return false
}

func TestComponentsFromTheLock(t *testing.T) {
	m, id := build(t, lockDoc, signatures{mirror("ceph/ceph", dCeph): true})

	ceph := component(t, m, "ceph")
	if ceph.Kind != "image" || ceph.Version != "v20.2.4" || ceph.Digest != dCeph ||
		ceph.Mirror != mirror("ceph/ceph", dCeph) || !ceph.Signed || ceph.BootstrapException {
		t.Errorf("ceph: %+v", ceph)
	}
	bao := component(t, m, "openbao-image")
	if !bao.BootstrapException || bao.Signed {
		t.Errorf("openbao: %+v", bao)
	}
	// Charts, binaries and toolchains are part of the manifest.
	for name, kind := range map[string]string{"cert-manager": "chart", "rke2": "binary", "go": "toolchain"} {
		c := component(t, m, name)
		if c.Kind != kind {
			t.Errorf("%s: kind %s, want %s", name, c.Kind, kind)
		}
		if c.Mirror != "" {
			t.Errorf("%s: a %s has no mirror reference, got %s", name, kind, c.Mirror)
		}
	}
	if d := component(t, m, "cert-manager").Digest; d != dChart {
		t.Errorf("chart digest: %s", d)
	}

	// The deployer is an image entry with its verified reference.
	dep := component(t, m, "officina-bootloader")
	if dep.Kind != "image" || dep.Digest != id.Digest() || dep.Version != revision {
		t.Errorf("deployer: %+v (identity %s)", dep, id.Image())
	}
	if len(m.Components) != 6 {
		t.Errorf("components: %d, want the 5 lock entries and the deployer", len(m.Components))
	}
}

func TestRunningImagesAndDeviations(t *testing.T) {
	m, _ := build(t, lockDoc, signatures{mirror("ceph/ceph", dCeph): true})

	if len(m.Running) != 5 {
		t.Fatalf("running: %+v", m.Running)
	}
	var mon inventory.Running
	for _, r := range m.Running {
		if r.Pod == "rook-ceph-mon-a" {
			mon = r
		}
	}
	if mon.Namespace != "rook-ceph" || mon.Container != "mon" || mon.Image != mirror("ceph/ceph", dCeph) || mon.ImageID == "" {
		t.Errorf("running entry: %+v", mon)
	}

	for pod, reason := range map[string]string{
		"tagged":   inventory.ReasonNotByDigest,
		"unknown":  inventory.ReasonNotInLock,
		"mismatch": inventory.ReasonDigestMismatch,
	} {
		if !deviation(m, pod, reason) {
			t.Errorf("pod %s: no %s deviation in %+v", pod, reason, m.Deviations)
		}
	}
	if len(devsOf(m, "rook-ceph-mon-a")) != 0 {
		t.Errorf("signed locked image reported: %+v", devsOf(m, "rook-ceph-mon-a"))
	}
	// The bootstrap exception is flagged on its component, not reported.
	if d := devsOf(m, "openbao-0"); len(d) != 0 {
		t.Errorf("bootstrap exception reported as deviation: %+v", d)
	}

	// Without a signature the same locked mirror reference is unsigned.
	m, _ = build(t, lockDoc, signatures{})
	if !deviation(m, "rook-ceph-mon-a", inventory.ReasonUnsigned) {
		t.Errorf("unsigned image not reported: %+v", m.Deviations)
	}
	if component(t, m, "ceph").Signed {
		t.Error("ceph reported as signed")
	}
	if d := devsOf(m, "openbao-0"); len(d) != 0 {
		t.Errorf("bootstrap exception reported as deviation: %+v", d)
	}
}

func devsOf(m *inventory.Manifest, pod string) []inventory.Deviation {
	var out []inventory.Deviation
	for _, d := range m.Deviations {
		if d.Pod == pod {
			out = append(out, d)
		}
	}
	return out
}

func TestPinnedDeployerWithAnotherDigest(t *testing.T) {
	m, id := build(t, lockDoc+pinnedDeployer, signatures{mirror("ceph/ceph", dCeph): true})
	dep := component(t, m, "officina-bootloader")
	if dep.Digest != id.Digest() {
		t.Errorf("deployer entry carries %s, want the running digest %s", dep.Digest, id.Digest())
	}
	found := false
	for _, d := range m.Deviations {
		if d.Reason == inventory.ReasonDigestMismatch && d.Image == id.Image() {
			found = true
		}
	}
	if !found {
		t.Errorf("no digest-mismatch deviation for the deployer %s: %+v", id.Image(), m.Deviations)
	}
	count := 0
	for _, c := range m.Components {
		if c.Name == "officina-bootloader" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("deployer listed %d times", count)
	}

	// The same digest as the lock pins is no deviation.
	m, id = build(t, lockDoc, signatures{mirror("ceph/ceph", dCeph): true})
	for _, d := range m.Deviations {
		if d.Image == id.Image() {
			t.Errorf("deployer reported without a pinned entry: %+v", d)
		}
	}
}

func TestDeployerNeedsAVerifiedIdentity(t *testing.T) {
	l, err := lock.Parse([]byte(lockDoc))
	if err != nil {
		t.Fatal(err)
	}
	_, err = inventory.Build(context.Background(), inventory.Input{
		Lock: l, DNSZone: zone, DeployerVersion: revision, Signatures: signatures{}, Kube: cluster(),
	})
	if err == nil {
		t.Fatal("manifest built without a verified deployer identity")
	}
}

func TestManifestJSONShape(t *testing.T) {
	m, _ := build(t, lockDoc, signatures{})
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string][]map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"components", "running", "deviations"} {
		if _, ok := doc[k]; !ok {
			t.Errorf("JSON lacks %s: %s", k, data)
		}
	}
	allowed := map[string][]string{
		"components": {"name", "kind", "version", "digest", "mirror", "signed", "bootstrapException", "licence"},
		"running":    {"namespace", "pod", "container", "image", "imageID"},
		"deviations": {"namespace", "pod", "container", "image", "reason"},
	}
	for k, items := range doc {
		for _, it := range items {
			for f := range it {
				ok := false
				for _, a := range allowed[k] {
					ok = ok || a == f
				}
				if !ok {
					t.Errorf("%s: unexpected field %s", k, f)
				}
			}
		}
	}
}

func TestEmptyClusterKeepsEmptyLists(t *testing.T) {
	l, err := lock.Parse([]byte(lockDoc))
	if err != nil {
		t.Fatal(err)
	}
	m, err := inventory.Build(context.Background(), inventory.Input{
		Lock: l, DNSZone: zone, Identity: verifiedIdentity(t), DeployerVersion: revision,
		Signatures: signatures{}, Kube: fake.NewClientset(),
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"running":[]`) || !strings.Contains(string(data), `"deviations":[]`) {
		t.Errorf("lists must be empty arrays, not null: %s", data)
	}
}
