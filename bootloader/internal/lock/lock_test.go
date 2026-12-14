// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lock_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
)

const zone = "lab1.example.org"

func day(s string) time.Time {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return t
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadLock(t *testing.T) {
	l, err := lock.Load("testdata/lock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Components) != 5 {
		t.Fatalf("components: got %d, want 5", len(l.Components))
	}
	c, ok := l.Component("ceph")
	if !ok || c.Kind != lock.KindImage || c.Version != "v20.2.4" || c.Stage != "gitops" {
		t.Fatalf("ceph: %+v", c)
	}
	if c.SBOM == nil || c.SBOM.Path != "charts/officina-sdv/sbom/ceph.spdx.json" {
		t.Fatalf("ceph sbom: %+v", c.SBOM)
	}
	if _, ok := l.Component("missing"); ok {
		t.Fatal("missing component found")
	}
	cm, _ := l.Component("cert-manager")
	if cm.Chart == nil || cm.Chart.Name != "cert-manager" || len(cm.Chart.Images) != 1 {
		t.Fatalf("chart: %+v", cm.Chart)
	}
	if ob, _ := l.Component("openbao"); !ob.BootstrapException {
		t.Fatal("openbao bootstrapException not read")
	}
	var names []string
	for _, c := range l.Images() {
		names = append(names, c.Name)
	}
	if strings.Join(names, ",") != "ceph,busybox,openbao" {
		t.Fatalf("images: %v", names)
	}
}

func TestLockRefusesInvalidDocuments(t *testing.T) {
	cases := map[string]string{
		"floating tag": strings.Replace(mustRead(t, "testdata/lock.yaml"), "version: v20.2.4", "version: latest", 1),
		"no digest":    strings.Replace(mustRead(t, "testdata/lock.yaml"), "    digest: sha256:1111111111111111111111111111111111111111111111111111111111111111\n", "", 1),
		"duplicate":    mustRead(t, "testdata/lock.yaml") + "  - {name: go, kind: toolchain, version: 1.27.3, source: x, licence: BSD-3-Clause, stage: deployer}\n",
		"not yaml":     "components: [",
	}
	for name, doc := range cases {
		if _, err := lock.Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := lock.Load("testdata/no-such-file.yaml"); err == nil {
		t.Error("missing file accepted")
	}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestMirrorPath(t *testing.T) {
	cases := map[string]string{
		"quay.io/ceph/ceph":         "ceph/ceph",
		"docker.io/library/busybox": "library/busybox",
		"openbao/openbao":           "openbao/openbao",
		"busybox":                   "library/busybox",
		"ghcr.io/officina-sdv/officina-bootloader":   "officina-sdv/officina-bootloader",
		"registry.k8s.io/kueue/charts/kueue":         "kueue/charts/kueue",
		"localhost:5000/team/app":                    "team/app",
		"localhost/app":                              "app",
		"oci://quay.io/jetstack/charts/cert-manager": "jetstack/charts/cert-manager",
	}
	for src, want := range cases {
		got, err := lock.MirrorPath(src)
		if err != nil || got != want {
			t.Errorf("MirrorPath(%q) = %q, %v; want %q", src, got, err, want)
		}
	}
	for _, bad := range []string{"", "quay.io/ceph/ceph:v20", "quay.io/ceph/ceph@sha256:11", "quay.io/", "https://example.org/x.tar.gz"} {
		if _, err := lock.MirrorPath(bad); err == nil {
			t.Errorf("MirrorPath(%q) accepted", bad)
		}
	}
}

func TestMirrorRefKeepsDigest(t *testing.T) {
	l, err := lock.Load("testdata/lock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, _ := l.Component("ceph")
	ref, err := c.MirrorRef(zone)
	if err != nil {
		t.Fatal(err)
	}
	want := "harbor.lab1.example.org/officina-mirror/ceph/ceph@" + c.Digest
	if ref != want {
		t.Fatalf("mirror ref: got %s, want %s", ref, want)
	}
	refs, err := l.MirrorRefs(zone)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 3 {
		t.Fatalf("mirror refs: %v", refs)
	}
	for name, r := range refs {
		comp, _ := l.Component(name)
		if !strings.HasSuffix(r, "@"+comp.Digest) {
			t.Errorf("%s: %s lost the digest", name, r)
		}
	}
	if refs["openbao"] != "harbor.lab1.example.org/officina-mirror/openbao/openbao@"+mustComp(t, l, "openbao").Digest {
		t.Errorf("openbao: %s", refs["openbao"])
	}

	noDigest := lock.Component{Name: "x", Kind: lock.KindImage, Source: "quay.io/x/y"}
	if _, err := noDigest.MirrorRef(zone); err == nil {
		t.Error("component without digest got a mirror reference")
	}
	chart := mustComp(t, l, "cert-manager")
	if _, err := chart.MirrorRef(zone); err == nil {
		t.Error("chart got an image mirror reference")
	}
	if _, err := c.MirrorRef(""); err == nil {
		t.Error("empty DNS zone accepted")
	}
	badSource := lock.Component{Name: "x", Kind: lock.KindImage, Source: "quay.io/x/y:tag", Digest: c.Digest}
	broken := &lock.Lock{Components: []lock.Component{badSource}}
	if _, err := broken.MirrorRefs(zone); err == nil {
		t.Error("source with a tag accepted")
	}
}

func mustComp(t *testing.T, l *lock.Lock, name string) lock.Component {
	t.Helper()
	c, ok := l.Component(name)
	if !ok {
		t.Fatalf("%s not in lock", name)
	}
	return c
}

func TestBootstrapExceptions(t *testing.T) {
	b, err := lock.LoadBootstrapExceptions("testdata/bootstrap-exceptions.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Signature) != 2 || b.Signature[0].Component != "openbao" || b.Signature[0].Namespace != "openbao" {
		t.Fatalf("signature: %+v", b.Signature)
	}
	if len(b.PodSecurity) != 1 || b.PodSecurity[0].Level != "baseline" {
		t.Fatalf("podSecurity: %+v", b.PodSecurity)
	}
	comp := b.PodSecurity[0].Components[0]
	if comp.Pods.OwnerKind != "StatefulSet" || comp.Placement.Nodes != "shared" || comp.Placement.Successor != "platform" {
		t.Fatalf("component: %+v", comp)
	}
	if got := b.SignatureComponents(); len(got) != 2 || !got["openbao"] || !got["cert-manager"] {
		t.Fatalf("signature components: %v", got)
	}
	// An exception by repository holds for any digest, in its namespace only.
	const controller = "quay.io/jetstack/cert-manager-controller"
	if !b.AllowsUnsigned("cert-manager", controller, "sha256:"+strings.Repeat("1", 64)) || b.AllowsUnsigned("default", controller, "sha256:"+strings.Repeat("1", 64)) {
		t.Fatal("an exception by repository does not respect the namespace")
	}
	// A pinned image is an exception at its digest only, in its namespace only.
	const bao = "quay.io/openbao/openbao"
	pinned := "sha256:" + strings.Repeat("5a", 32)
	if !b.AllowsUnsigned("openbao", bao, pinned) {
		t.Error("the pinned image is not an exception in its namespace")
	}
	for name, c := range map[string][3]string{
		"another digest":     {"openbao", bao, "sha256:" + strings.Repeat("0", 64)},
		"no digest":          {"openbao", bao, ""},
		"another namespace":  {"default", bao, pinned},
		"another repository": {"openbao", "quay.io/example/openbao", pinned},
	} {
		if b.AllowsUnsigned(c[0], c[1], c[2]) {
			t.Errorf("%s: %s@%s in %s is an exception", name, c[1], c[2], c[0])
		}
	}

	bad := strings.Replace(mustRead(t, "testdata/bootstrap-exceptions.yaml"), "namespace: openbao\n    pinnedImages", "namespace: \"*\"\n    pinnedImages", 1)
	if _, err := lock.ParseBootstrapExceptions([]byte(bad)); err == nil {
		t.Error("wildcard namespace accepted")
	}
	if _, err := lock.LoadBootstrapExceptions("testdata/none.yaml"); err == nil {
		t.Error("missing file accepted")
	}
}

func TestVulnerabilityExceptions(t *testing.T) {
	v, err := lock.LoadVulnerabilityExceptions("testdata/vulnerability-exceptions.yaml")
	if err != nil {
		t.Fatal(err)
	}
	today := day("2026-10-30")
	expired := v.Expired(today)
	if len(expired) != 1 || expired[0].Vulnerability != "GHSA-abcd-efgh-ijkl" {
		t.Fatalf("expired: %+v", expired)
	}
	if !v.Covers("CVE-2026-10001", "ceph", today) {
		t.Error("unexpired exception does not cover its component")
	}
	if v.Covers("CVE-2026-10001", "busybox", today) {
		t.Error("exception covers a component it does not list")
	}
	if v.Covers("GHSA-abcd-efgh-ijkl", "busybox", today) {
		t.Error("expired exception still covers")
	}
	if !v.Covers("GHSA-abcd-efgh-ijkl", "busybox", day("2026-10-15")) {
		t.Error("exception does not cover on its expiry day")
	}
	if v.Covers("CVE-2026-99999", "ceph", today) {
		t.Error("unlisted finding covered")
	}
	if len(v.Expired(day("2026-12-01"))) != 2 {
		t.Error("both exceptions should be expired in December")
	}

	bad := strings.Replace(mustRead(t, "testdata/vulnerability-exceptions.yaml"), "CVE-2026-10001", "CVE-26-1", 1)
	if _, err := lock.ParseVulnerabilityExceptions([]byte(bad)); err == nil {
		t.Error("bad vulnerability ID accepted")
	}
	if _, err := lock.LoadVulnerabilityExceptions("testdata/none.yaml"); err == nil {
		t.Error("missing file accepted")
	}
	p := writeTemp(t, "v.yaml", "apiVersion: platform.officina-sdv.github.io/v1alpha1\nkind: VulnerabilityExceptions\nexceptions:\n  - vulnerability: CVE-2026-10002\n    components: [ceph]\n    reason: A reason that is long enough here.\n    expires: \"2026-02-30\"\n    approver: x\n")
	if _, err := lock.LoadVulnerabilityExceptions(p); err == nil {
		t.Error("impossible expiry date accepted")
	}
}
