// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/schemas"
)

const lockRel = "charts/officina-sdv/components.lock.yaml"

// fixture is a temporary repository with a lock, a fake registry, a fake
// download server and a stub SBOM scanner on PATH.
type fixture struct {
	t        *testing.T
	repo     string
	regHost  string
	binary   []byte
	chartTgz []byte
	env      map[string]string
	head     string
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func chartArchive(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("apiVersion: v2\nname: demo\nversion: 1.2.3\n")
	if err := tw.WriteHeader(&tar.Header{Name: "demo/Chart.yaml", Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, repo: t.TempDir(), binary: []byte("#!/bin/true\nfake tool\n"), env: map[string]string{}}
	f.chartTgz = chartArchive(t)

	reg := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(reg.Close)
	f.regHost = strings.TrimPrefix(reg.URL, "http://")

	mux := http.NewServeMux()
	mux.HandleFunc("/tool-1.0.0", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(f.binary) })
	mux.HandleFunc("/charts/index.yaml", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "apiVersion: v1\nentries:\n  demo:\n  - name: demo\n    version: 1.2.3\n    urls: [demo-1.2.3.tgz]\n  - name: demo\n    version: 1.2.2\n    urls: [demo-1.2.2.tgz]\n")
	})
	mux.HandleFunc("/charts/demo-1.2.3.tgz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(f.chartTgz) })
	dl := httptest.NewServer(mux)
	t.Cleanup(dl.Close)

	// Upstream image (multi-architecture index) and an OCI chart.
	idx, err := random.Index(256, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := name.ParseReference(f.regHost+"/upstream/app:v1.0.0", name.Insecure)
	if err := remote.WriteIndex(ref, idx); err != nil {
		t.Fatal(err)
	}
	idxDigest, err := idx.Digest()
	if err != nil {
		t.Fatal(err)
	}
	baseSBOM := `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"base","packages":[]}` + "\n"
	f.write("charts/officina-sdv/sbom/distroless-static.spdx.json", baseSBOM)
	img, _ := random.Image(128, 1)
	cref, _ := name.ParseReference(f.regHost+"/charts/ocidemo:2.0.0", name.Insecure)
	if err := remote.Write(cref, img); err != nil {
		t.Fatal(err)
	}

	// Stub scanner: writes an SPDX document that names the scanned reference.
	bin := t.TempDir()
	scanner := `#!/usr/bin/env bash
set -euo pipefail
out=""; ref=""
while [ $# -gt 0 ]; do
  case "$1" in
    image|--format) [ "$1" = "--format" ] && shift; shift ;;
    --output) out="$2"; shift 2 ;;
    *) ref="$1"; shift ;;
  esac
done
printf '{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"%s","packages":[]}\n' "$ref" >"$out"
`
	if err := os.WriteFile(filepath.Join(bin, "trivy"), []byte(scanner), 0o755); err != nil {
		t.Fatal(err)
	}
	f.env["PATH"] = bin + string(os.PathListSeparator) + os.Getenv("PATH")

	lock := fmt.Sprintf(`# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
apiVersion: platform.officina-sdv.github.io/v1alpha1
kind: ComponentLock
components:
  - name: app
    kind: image
    version: v1.0.0
    source: %[1]s/upstream/app
    licence: Apache-2.0
    stage: gitops
  - name: distroless-static
    kind: image
    version: v1.0.0
    source: %[1]s/upstream/app
    digest: %[3]s
    licence: Apache-2.0
    stage: deployer
    sbom:
      path: charts/officina-sdv/sbom/distroless-static.spdx.json
      sha256: "%[4]s"
  - name: demo
    kind: chart
    version: 1.2.3
    source: %[2]s/charts
    licence: Apache-2.0
    stage: gitops
    chart:
      name: demo
  - name: ocidemo
    kind: chart
    version: 2.0.0
    source: oci://%[1]s/charts
    licence: Apache-2.0
    stage: gitops
    chart:
      name: ocidemo
  - name: tool
    kind: binary
    version: 1.0.0
    source: %[2]s/tool-1.0.0
    licence: MIT
    stage: deployer
  - name: trivy
    kind: binary
    version: 0.70.0
    source: %[2]s/tool-1.0.0
    licence: Apache-2.0
    stage: deployer
  - name: go
    kind: toolchain
    version: 1.27.3
    source: https://go.dev/dl/
    licence: BSD-3-Clause
    stage: deployer
`, f.regHost, dl.URL, idxDigest.String(), sha([]byte(baseSBOM)))
	f.write(lockRel, lock)
	f.write("README.md", "demo\n")
	git(t, f.repo, "init", "-q", "-b", "main")
	git(t, f.repo, "-c", "user.name=T", "-c", "user.email=t@example.org", "add", "-A")
	git(t, f.repo, "-c", "user.name=T", "-c", "user.email=t@example.org", "commit", "-q", "-m", "initial")
	f.head = git(t, f.repo, "rev-parse", "HEAD")
	return f
}

func (f *fixture) write(rel, content string) {
	f.t.Helper()
	p := filepath.Join(f.repo, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) run(args ...string) (int, string) {
	f.t.Helper()
	var out bytes.Buffer
	getenv := func(k string) string {
		if v, ok := f.env[k]; ok {
			return v
		}
		if k == "CI" {
			return ""
		}
		return os.Getenv(k)
	}
	all := append([]string{args[0], "--repo", f.repo, "--insecure-registry", f.regHost}, args[1:]...)
	code := run(context.Background(), all, &out, &out, getenv)
	return code, out.String()
}

type lockDoc struct {
	Components []map[string]any `json:"components"`
}

func (f *fixture) lock() (lockDoc, []byte) {
	f.t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.repo, lockRel))
	if err != nil {
		f.t.Fatal(err)
	}
	var d lockDoc
	if err := yaml.Unmarshal(raw, &d); err != nil {
		f.t.Fatal(err)
	}
	return d, raw
}

func (d lockDoc) entry(n string) map[string]any {
	for _, c := range d.Components {
		if c["name"] == n {
			return c
		}
	}
	return nil
}

func digestOf(t *testing.T, ref string) string {
	t.Helper()
	r, _ := name.ParseReference(ref, name.Insecure)
	desc, err := remote.Head(r)
	if err != nil {
		t.Fatal(err)
	}
	return desc.Digest.String()
}

func TestResolveRecordsDigestsAndSBOMs(t *testing.T) {
	f := newFixture(t)
	code, out := f.run("resolve")
	if code != 0 {
		t.Fatalf("resolve: exit %d\n%s", code, out)
	}
	d, raw := f.lock()
	want := digestOf(t, f.regHost+"/upstream/app:v1.0.0")
	if got := d.entry("app")["digest"]; got != want {
		t.Errorf("image digest: got %v, want index digest %s", got, want)
	}
	if got := d.entry("ocidemo")["digest"]; got != digestOf(t, f.regHost+"/charts/ocidemo:2.0.0") {
		t.Errorf("OCI chart digest: got %v", got)
	}
	if got := d.entry("demo")["digest"]; got != "sha256:"+sha(f.chartTgz) {
		t.Errorf("chart archive digest: got %v", got)
	}
	if got := d.entry("tool")["digest"]; got != "sha256:"+sha(f.binary) {
		t.Errorf("binary digest: got %v", got)
	}
	sb, ok := d.entry("app")["sbom"].(map[string]any)
	if !ok {
		t.Fatalf("no sbom recorded for the image: %v", d.entry("app"))
	}
	if sb["path"] != "charts/officina-sdv/sbom/app.spdx.json" {
		t.Errorf("sbom path: %v", sb["path"])
	}
	content, err := os.ReadFile(filepath.Join(f.repo, "charts/officina-sdv/sbom/app.spdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	if sb["sha256"] != sha(content) {
		t.Errorf("sbom sha256 does not match the file")
	}
	if !strings.Contains(string(content), "upstream/app@"+want) {
		t.Errorf("SBOM not generated from the resolved digest: %s", content)
	}
	if !bytes.HasPrefix(raw, []byte("# SPDX-FileCopyrightText")) {
		t.Errorf("lock header comment lost")
	}
	if err := schemas.ValidateYAML("components-lock", raw); err != nil {
		t.Errorf("resolved lock does not match the schema: %v", err)
	}
	// A second run finds every recorded digest unchanged.
	if code, out := f.run("resolve"); code != 0 {
		t.Fatalf("second resolve: exit %d\n%s", code, out)
	}
}

func TestResolveFailsOnDigestMismatch(t *testing.T) {
	f := newFixture(t)
	_, before := f.lock()
	wrong := strings.Replace(string(before), "    source: "+f.regHost+"/upstream/app\n    licence: Apache-2.0\n    stage: gitops",
		"    source: "+f.regHost+"/upstream/app\n    digest: sha256:"+strings.Repeat("0", 64)+"\n    licence: Apache-2.0\n    stage: gitops", 1)
	f.write(lockRel, wrong)
	code, out := f.run("resolve")
	if code == 0 {
		t.Fatalf("resolve accepted a digest mismatch\n%s", out)
	}
	if !strings.Contains(out, "app") || !strings.Contains(out, "digest") {
		t.Errorf("message does not name the entry and the digest: %s", out)
	}
	_, after := f.lock()
	if string(after) != wrong {
		t.Errorf("lock changed after a failed run")
	}
}

func TestResolveRefusedInCI(t *testing.T) {
	f := newFixture(t)
	f.env["CI"] = "true"
	code, out := f.run("resolve")
	if code == 0 || !strings.Contains(out, "CI") {
		t.Fatalf("resolve ran with CI=true: exit %d\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(f.repo, "charts/officina-sdv/sbom/app.spdx.json")); err == nil {
		t.Errorf("SBOM written with CI=true")
	}
}

// releaseSBOM is an SBOM as attached to a released image: it describes the
// image by its digest.
func releaseSBOM(digest string) string {
	enc := strings.Replace(digest, ":", "%3A", 1)
	return fmt.Sprintf(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"officina-handshake",
"documentDescribes":["SPDXRef-image"],
"packages":[{"SPDXID":"SPDXRef-image","name":"officina-handshake","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:oci/officina-handshake@%s"}]}]}`, enc)
}

func (f *fixture) addProjectImage() {
	f.t.Helper()
	// Resolve first, so that every other entry is complete and the lock can
	// be validated after the pin.
	if code, out := f.run("resolve"); code != 0 {
		f.t.Fatalf("resolve: exit %d\n%s", code, out)
	}
	_, raw := f.lock()
	f.write(lockRel, string(raw)+`  - name: officina-handshake
    kind: image
    version: 0.1.0
    source: ghcr.io/officina-sdv/officina-handshake
    licence: Apache-2.0
    stage: gitops
`)
}

func TestPinSetsBuiltFrom(t *testing.T) {
	f := newFixture(t)
	f.addProjectImage()
	digest := "sha256:" + strings.Repeat("cd", 32)
	f.write("sbom.json", releaseSBOM(digest))
	code, out := f.run("pin", "--image", "officina-handshake", "--digest", digest, "--built-from", f.head,
		"--sbom", filepath.Join(f.repo, "sbom.json"), "--base-image", "distroless-static")
	if code != 0 {
		t.Fatalf("pin: exit %d\n%s", code, out)
	}
	d, raw := f.lock()
	e := d.entry("officina-handshake")
	if e["builtFrom"] != f.head || e["digest"] != digest || e["baseImage"] != "distroless-static" {
		t.Errorf("pinned entry: %v", e)
	}
	sb, _ := e["sbom"].(map[string]any)
	content, err := os.ReadFile(filepath.Join(f.repo, "charts/officina-sdv/sbom/officina-handshake.spdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	if sb["path"] != "charts/officina-sdv/sbom/officina-handshake.spdx.json" || sb["sha256"] != sha(content) {
		t.Errorf("sbom: %v", sb)
	}
	if err := schemas.ValidateYAML("components-lock", raw); err != nil {
		t.Errorf("pinned lock does not match the schema: %v", err)
	}
}

func TestPinRefusesCommitNotAncestorOfHead(t *testing.T) {
	f := newFixture(t)
	f.addProjectImage()
	git(t, f.repo, "checkout", "-q", "-b", "side")
	f.write("side.txt", "x\n")
	git(t, f.repo, "-c", "user.name=T", "-c", "user.email=t@example.org", "add", "side.txt")
	git(t, f.repo, "-c", "user.name=T", "-c", "user.email=t@example.org", "commit", "-q", "-m", "side")
	side := git(t, f.repo, "rev-parse", "HEAD")
	git(t, f.repo, "checkout", "-q", "main")
	digest := "sha256:" + strings.Repeat("cd", 32)
	f.write("sbom.json", releaseSBOM(digest))
	for _, from := range []string{side, strings.Repeat("e", 40), "main", f.head[:12]} {
		code, out := f.run("pin", "--image", "officina-handshake", "--digest", digest, "--built-from", from,
			"--sbom", filepath.Join(f.repo, "sbom.json"), "--base-image", "distroless-static")
		if code == 0 {
			t.Errorf("pin accepted built-from %q\n%s", from, out)
		}
	}
	d, _ := f.lock()
	if _, ok := d.entry("officina-handshake")["builtFrom"]; ok {
		t.Errorf("lock changed by a refused pin")
	}
}

func TestPinRefusesSBOMOfAnotherDigest(t *testing.T) {
	f := newFixture(t)
	f.addProjectImage()
	digest := "sha256:" + strings.Repeat("cd", 32)
	f.write("sbom.json", releaseSBOM("sha256:"+strings.Repeat("ef", 32)))
	code, out := f.run("pin", "--image", "officina-handshake", "--digest", digest, "--built-from", f.head,
		"--sbom", filepath.Join(f.repo, "sbom.json"), "--base-image", "distroless-static")
	if code == 0 || !strings.Contains(out, "subject") {
		t.Fatalf("pin accepted an SBOM of another digest: exit %d\n%s", code, out)
	}
}

func TestPinRequiresLockedBaseImage(t *testing.T) {
	f := newFixture(t)
	f.addProjectImage()
	digest := "sha256:" + strings.Repeat("cd", 32)
	f.write("sbom.json", releaseSBOM(digest))
	base := []string{"pin", "--image", "officina-handshake", "--digest", digest, "--built-from", f.head, "--sbom", filepath.Join(f.repo, "sbom.json")}
	for name, extra := range map[string][]string{
		"missing":   nil,
		"unknown":   {"--base-image", "no-such-image"},
		"not image": {"--base-image", "demo"},
	} {
		if code, out := f.run(append(append([]string{}, base...), extra...)...); code == 0 {
			t.Errorf("%s base image accepted\n%s", name, out)
		}
	}
}

func TestPinDistributionSnapshot(t *testing.T) {
	const url = "https://snapshot.debian.org/archive/debian/20261015T000000Z/"
	cases := []struct {
		name, url, list string
		ok              bool
	}{
		{"pinned", url, "# SPDX-License-Identifier: Apache-2.0\n\npython3 3.13.5-1\nopenssh-client 1:10.0p1-7\n", true},
		{"no timestamp", "https://snapshot.debian.org/archive/debian/latest/", "python3 3.13.5-1\n", false},
		{"not snapshot", "https://deb.debian.org/debian/", "python3 3.13.5-1\n", false},
		{"bad line", url, "python3\n", false},
		{"three fields", url, "python3 3.13.5-1 amd64\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.addProjectImage()
			digest := "sha256:" + strings.Repeat("cd", 32)
			f.write("sbom.json", releaseSBOM(digest))
			f.write("bootloader/distribution-packages.txt", c.list)
			code, out := f.run("pin", "--image", "officina-handshake", "--digest", digest, "--built-from", f.head,
				"--sbom", filepath.Join(f.repo, "sbom.json"), "--base-image", "distroless-static",
				"--distribution-snapshot", c.url, "--package-list", "bootloader/distribution-packages.txt")
			if c.ok != (code == 0) {
				t.Fatalf("exit %d, want ok=%v\n%s", code, c.ok, out)
			}
			if !c.ok {
				return
			}
			d, raw := f.lock()
			ds, _ := d.entry("officina-handshake")["distributionSnapshot"].(map[string]any)
			pl, _ := ds["packageList"].(map[string]any)
			if ds["url"] != c.url || pl["path"] != "bootloader/distribution-packages.txt" || pl["sha256"] != sha([]byte(c.list)) {
				t.Errorf("distributionSnapshot: %v", ds)
			}
			if err := schemas.ValidateYAML("components-lock", raw); err != nil {
				t.Errorf("lock does not match the schema: %v", err)
			}
		})
	}
}

func TestGetPrintsField(t *testing.T) {
	f := newFixture(t)
	code, out := f.run("get", "distroless-static", "version")
	if code != 0 || strings.TrimSpace(out) != "v1.0.0" {
		t.Fatalf("get: exit %d, %q", code, out)
	}
	if code, _ := f.run("get", "no-such", "version"); code == 0 {
		t.Errorf("get of an unknown entry succeeded")
	}
}
