// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// deployerFixture serves a chart repository, the tool downloads and an
// OpenTofu provider registry, and writes the lock and two OpenTofu modules
// that name every input of the deployer image.
type deployerFixture struct {
	srv       *httptest.Server
	lock      string
	modules   string
	files     map[string][]byte // path served -> content
	providers map[string][]byte // provider type -> zip content
}

func providerLockHCL(providers map[string][]byte, extraHash string) string {
	var b strings.Builder
	b.WriteString("# This file is maintained automatically by \"tofu init\".\n\n")
	versions := map[string]string{"helm": "3.3.0", "kubernetes": "3.4.0"}
	for _, typ := range []string{"helm", "kubernetes"} {
		fmt.Fprintf(&b, "provider \"registry.opentofu.org/hashicorp/%s\" {\n  version     = %q\n  constraints = %q\n  hashes = [\n",
			typ, versions[typ], versions[typ])
		fmt.Fprintf(&b, "    \"h1:AAAA%s=\",\n", typ)
		if extraHash != "" {
			fmt.Fprintf(&b, "    \"zh:%s\",\n", extraHash)
		}
		if zip, ok := providers[typ]; ok {
			fmt.Fprintf(&b, "    \"zh:%s\",\n", sha256Hex(zip))
		}
		b.WriteString("  ]\n}\n\n")
	}
	return b.String()
}

// providerZip is a provider package: the executable and a licence file.
func providerZip(t *testing.T, exe, content string, extra ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, mode os.FileMode, body string) {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.SetMode(mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	add(exe, 0o755, content)
	add("LICENSE", 0o644, "licence text")
	for _, name := range extra {
		add(name, 0o644, "extra")
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newDeployerFixture(t *testing.T) *deployerFixture {
	t.Helper()
	f := &deployerFixture{files: map[string][]byte{}, providers: map[string][]byte{
		"helm":       providerZip(t, "terraform-provider-helm_v3.3.0", "helm provider"),
		"kubernetes": providerZip(t, "terraform-provider-kubernetes_v3.4.0", "kubernetes provider"),
	}}
	charts := []string{"cilium", "coredns", "metrics-server", "cert-manager", "openbao", "harbor", "external-secrets", "argo-cd"}
	var index strings.Builder
	index.WriteString("apiVersion: v1\nentries:\n")
	for _, c := range charts {
		fmt.Fprintf(&index, "  %s:\n    - version: 1.0.0\n      urls: [charts/%s-1.0.0.tgz]\n", c, c)
		f.files["/repo/charts/"+c+"-1.0.0.tgz"] = []byte("archive of " + c)
	}
	f.files["/repo/index.yaml"] = []byte(index.String())
	f.files["/files/standard-install.yaml"] = []byte("kind: CustomResourceDefinition\n")
	f.files["/files/local-path-storage.yaml"] = []byte("kind: Namespace\n")
	f.files["/files/tofu.tar.gz"] = tarGz(t, "tofu", []byte("#!/bin/sh\necho tofu\n"))
	f.files["/files/helm.tar.gz"] = tarGz(t, "helm", []byte("#!/bin/sh\necho helm\n"))
	f.files["/files/kubectl"] = []byte("#!/bin/sh\necho kubectl\n")
	f.files["/files/cosign"] = []byte("#!/bin/sh\necho cosign\n")
	f.files["/files/crane.tar.gz"] = tarGz(t, "crane", []byte("#!/bin/sh\necho crane\n"))
	f.files["/files/ansible-posix-2.2.2.tar.gz"] = []byte("ansible.posix collection")

	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if data, ok := f.files[r.URL.Path]; ok {
			_, _ = w.Write(data)
			return
		}
		// GET /v1/providers/<namespace>/<type>/<version>/download/<os>/<arch>
		if m := regexp.MustCompile(`^/v1/providers/hashicorp/([a-z]+)/([0-9.]+)/download/linux/amd64$`).FindStringSubmatch(r.URL.Path); m != nil {
			zip, ok := f.providers[m[1]]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"filename":     "terraform-provider-" + m[1] + "_" + m[2] + "_linux_amd64.zip",
				"download_url": f.srv.URL + "/providers/" + m[1] + ".zip",
				"shasum":       sha256Hex(zip),
			})
			return
		}
		if m := regexp.MustCompile(`^/providers/([a-z]+)\.zip$`).FindStringSubmatch(r.URL.Path); m != nil {
			if zip, ok := f.providers[m[1]]; ok {
				_, _ = w.Write(zip)
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(f.srv.Close)

	repo := f.srv.URL + "/repo"
	digest := func(p string) string { return "sha256:" + sha256Hex(f.files[p]) }
	var lock strings.Builder
	for _, c := range charts {
		lock.WriteString(chartEntryYAML(c, c, "1.0.0", repo, digest("/repo/charts/"+c+"-1.0.0.tgz")))
	}
	lock.WriteString(entryYAML("gateway-api-crds", "v1.6.3", f.srv.URL+"/files/standard-install.yaml", digest("/files/standard-install.yaml")))
	lock.WriteString(entryYAML("local-path-provisioner-manifest", "v0.0.37", f.srv.URL+"/files/local-path-storage.yaml", digest("/files/local-path-storage.yaml")))
	lock.WriteString(entryYAML("opentofu", "v1.13.2", f.srv.URL+"/files/tofu.tar.gz", digest("/files/tofu.tar.gz")))
	lock.WriteString(entryYAML("helm", "v4.3.1", f.srv.URL+"/files/helm.tar.gz", digest("/files/helm.tar.gz")))
	lock.WriteString(entryYAML("kubectl", "v1.36.5", f.srv.URL+"/files/kubectl", digest("/files/kubectl")))
	lock.WriteString(entryYAML("cosign", "v3.1.4", f.srv.URL+"/files/cosign", digest("/files/cosign")))
	lock.WriteString(entryYAML("crane", "v0.22.1", f.srv.URL+"/files/crane.tar.gz", digest("/files/crane.tar.gz")))
	lock.WriteString(entryYAML("ansible-posix", "2.2.2", f.srv.URL+"/files/ansible-posix-2.2.2.tar.gz", digest("/files/ansible-posix-2.2.2.tar.gz")))
	f.lock = writeLock(t, lock.String())

	f.modules = t.TempDir()
	for _, m := range []string{"stage2-cluster-infra", "stage3-foundation"} {
		dir := filepath.Join(f.modules, m)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".terraform.lock.hcl"), []byte(providerLockHCL(f.providers, "")), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *deployerFixture) run(root string) (int, string) {
	var out, errb bytes.Buffer
	rc := run([]string{"--deployer-inputs", root, "--lock", f.lock, "--tofu-modules", f.modules,
		"--provider-registry", f.srv.URL, "--cache", filepath.Join(filepath.Dir(root), "cache")}, &out, &errb)
	return rc, errb.String()
}

// TestDeployerInputs checks that every input of the deployer image is placed
// in the image's layout under the root, each verified against the lock or the
// modules' provider lock files.
func TestDeployerInputs(t *testing.T) {
	f := newDeployerFixture(t)
	root := filepath.Join(t.TempDir(), "share")
	if rc, msg := f.run(root); rc != 0 {
		t.Fatalf("exit %d: %s", rc, msg)
	}
	want := map[string][]byte{
		"bootloader/addons/cilium/chart.tgz":                       f.files["/repo/charts/cilium-1.0.0.tgz"],
		"bootloader/addons/coredns/chart.tgz":                      f.files["/repo/charts/coredns-1.0.0.tgz"],
		"bootloader/addons/metrics-server/chart.tgz":               f.files["/repo/charts/metrics-server-1.0.0.tgz"],
		"bootloader/addons/gateway-api-crds/standard-install.yaml": f.files["/files/standard-install.yaml"],
		"chart-archives/cert-manager/chart.tgz":                    f.files["/repo/charts/cert-manager-1.0.0.tgz"],
		"chart-archives/openbao/chart.tgz":                         f.files["/repo/charts/openbao-1.0.0.tgz"],
		"chart-archives/harbor/chart.tgz":                          f.files["/repo/charts/harbor-1.0.0.tgz"],
		"chart-archives/external-secrets/chart.tgz":                f.files["/repo/charts/external-secrets-1.0.0.tgz"],
		"chart-archives/argo-cd/chart.tgz":                         f.files["/repo/charts/argo-cd-1.0.0.tgz"],
		"manifests/local-path-storage.yaml":                        f.files["/files/local-path-storage.yaml"],
		"ansible/ansible-posix.tar.gz":                             f.files["/files/ansible-posix-2.2.2.tar.gz"],
		// The provider mirror uses the unpacked layout, so that OpenTofu links
		// to it instead of copying the providers into its data directory.
		"tofu-providers/registry.opentofu.org/hashicorp/helm/3.3.0/linux_amd64/terraform-provider-helm_v3.3.0":             []byte("helm provider"),
		"tofu-providers/registry.opentofu.org/hashicorp/helm/3.3.0/linux_amd64/LICENSE":                                    []byte("licence text"),
		"tofu-providers/registry.opentofu.org/hashicorp/kubernetes/3.4.0/linux_amd64/terraform-provider-kubernetes_v3.4.0": []byte("kubernetes provider"),
		"tofu-providers/registry.opentofu.org/hashicorp/kubernetes/3.4.0/linux_amd64/LICENSE":                              []byte("licence text"),
	}
	for _, exe := range []string{"helm/3.3.0/linux_amd64/terraform-provider-helm_v3.3.0", "kubernetes/3.4.0/linux_amd64/terraform-provider-kubernetes_v3.4.0"} {
		info, err := os.Stat(filepath.Join(root, "tofu-providers", "registry.opentofu.org", "hashicorp", filepath.FromSlash(exe)))
		if err != nil || info.Mode().Perm()&0o111 == 0 {
			t.Errorf("provider %s is not executable: %v", exe, err)
		}
	}
	for rel, content := range want {
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil || !bytes.Equal(got, content) {
			t.Errorf("%s: %q %v", rel, got, err)
		}
	}
	for _, exe := range []string{"tofu", "helm", "kubectl", "cosign", "crane"} {
		got, err := os.ReadFile(filepath.Join(root, "bin", exe))
		if err != nil || !strings.Contains(string(got), "echo "+exe) {
			t.Errorf("bin/%s: %q %v", exe, got, err)
		}
	}
	// Nothing else is placed.
	var placed []string
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			rel, _ := filepath.Rel(root, p)
			placed = append(placed, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(placed)
	if len(placed) != len(want)+5 {
		t.Errorf("placed %d files, want %d: %v", len(placed), len(want)+5, placed)
	}
}

func TestDeployerInputsRefusals(t *testing.T) {
	t.Run("provider not in the lock file", func(t *testing.T) {
		f := newDeployerFixture(t)
		// The registry serves another package than the one the lock file records.
		f.providers["kubernetes"] = providerZip(t, "terraform-provider-kubernetes_v3.4.0", "another kubernetes provider")
		rc, msg := f.run(filepath.Join(t.TempDir(), "share"))
		if rc != 1 || !strings.Contains(msg, "kubernetes") || !strings.Contains(msg, ".terraform.lock.hcl") {
			t.Fatalf("exit %d: %s", rc, msg)
		}
	})
	t.Run("provider download differs from the registry checksum", func(t *testing.T) {
		f := newDeployerFixture(t)
		// The lock file and registry agree on a checksum that the download does not have.
		other := strings.Repeat("b", 64)
		for _, m := range []string{"stage2-cluster-infra", "stage3-foundation"} {
			if err := os.WriteFile(filepath.Join(f.modules, m, ".terraform.lock.hcl"), []byte(providerLockHCL(nil, other)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		f.srv.Config.Handler = wrapShasum(f.srv.Config.Handler, other)
		rc, msg := f.run(filepath.Join(t.TempDir(), "share"))
		if rc != 1 || !strings.Contains(msg, "SHA-256") {
			t.Fatalf("exit %d: %s", rc, msg)
		}
	})
	t.Run("two modules lock different provider versions", func(t *testing.T) {
		f := newDeployerFixture(t)
		p := filepath.Join(f.modules, "stage3-foundation", ".terraform.lock.hcl")
		data, _ := os.ReadFile(p)
		if err := os.WriteFile(p, bytes.Replace(data, []byte(`"3.3.0"`), []byte(`"3.2.0"`), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		rc, msg := f.run(filepath.Join(t.TempDir(), "share"))
		if rc != 1 || !strings.Contains(msg, "helm") {
			t.Fatalf("exit %d: %s", rc, msg)
		}
	})
	t.Run("provider package with a path outside its directory", func(t *testing.T) {
		f := newDeployerFixture(t)
		f.providers["helm"] = providerZip(t, "terraform-provider-helm_v3.3.0", "helm provider", "../escaped")
		for _, m := range []string{"stage2-cluster-infra", "stage3-foundation"} {
			if err := os.WriteFile(filepath.Join(f.modules, m, ".terraform.lock.hcl"), []byte(providerLockHCL(f.providers, "")), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		share := filepath.Join(t.TempDir(), "share")
		rc, msg := f.run(share)
		if rc != 1 || !strings.Contains(msg, "escaped") {
			t.Fatalf("exit %d: %s", rc, msg)
		}
	})
	t.Run("tampered chart archive", func(t *testing.T) {
		f := newDeployerFixture(t)
		f.files["/repo/charts/harbor-1.0.0.tgz"] = []byte("tampered")
		rc, msg := f.run(filepath.Join(t.TempDir(), "share"))
		if rc != 1 || !strings.Contains(msg, "the lock records") {
			t.Fatalf("exit %d: %s", rc, msg)
		}
	})
	t.Run("missing lock entry", func(t *testing.T) {
		f := newDeployerFixture(t)
		data, _ := os.ReadFile(f.lock)
		if err := os.WriteFile(f.lock, bytes.Replace(data, []byte("name: crane"), []byte("name: other-crane"), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		rc, msg := f.run(filepath.Join(t.TempDir(), "share"))
		if rc != 1 || !strings.Contains(msg, "crane") {
			t.Fatalf("exit %d: %s", rc, msg)
		}
	})
}

// wrapShasum makes the provider registry report shasum for every package.
func wrapShasum(next http.Handler, shasum string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v1/providers/") {
			next.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)
		var doc map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			w.WriteHeader(rec.Code)
			return
		}
		doc["shasum"] = shasum
		_ = json.NewEncoder(w).Encode(doc)
	})
}
