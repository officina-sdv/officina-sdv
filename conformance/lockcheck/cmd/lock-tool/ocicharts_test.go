// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// pushOCIChart pushes a Helm chart artefact to an in-process registry and
// returns the repository (oci://<host>/charts) and the manifest digest.
func pushOCIChart(t *testing.T, chartName, version string, archive []byte) (string, string) {
	t.Helper()
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	layer := static.NewLayer(archive, types.MediaType("application/vnd.cncf.helm.chart.content.v1.tar+gzip"))
	img, err := mutate.Append(empty.Image, mutate.Addendum{Layer: layer})
	if err != nil {
		t.Fatal(err)
	}
	img = mutate.ConfigMediaType(img, types.MediaType("application/vnd.cncf.helm.config.v1+json"))
	ref, err := name.ParseReference(host+"/charts/"+chartName+":"+version, name.Insecure)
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
	return "oci://" + host + "/charts", d.String()
}

// A chart from an OCI repository is pulled by the locked manifest digest and
// its chart layer is placed as the archive.
func TestChartDepsFromAnOCIRepository(t *testing.T) {
	archive := []byte("oci chart archive bytes")
	repo, digest := pushOCIChart(t, "upstream", "0.20.4", archive)
	lock := writeLock(t, chartEntryYAML("upstream", "upstream", "0.20.4", repo, digest))
	chart := writeChart(t, "  - name: upstream\n    version: 0.20.4\n    repository: "+repo+"\n")
	cache := t.TempDir()
	var out, errb bytes.Buffer
	if rc := run([]string{"--chart-deps", "--lock", lock, "--cache", cache, chart}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	got, err := os.ReadFile(filepath.Join(chart, "charts", "upstream-0.20.4.tgz"))
	if err != nil || !bytes.Equal(got, archive) {
		t.Fatalf("placed archive %q, %v", got, err)
	}
	// The manifest is placed next to the lock: its SHA-256 is the locked
	// digest and it names the archive's, so the archive is checked offline.
	manifest, err := os.ReadFile(filepath.Join(filepath.Dir(lock), "chart-manifests", "upstream-0.20.4.json"))
	if err != nil {
		t.Fatalf("manifest not placed: %v", err)
	}
	if sum := sha256.Sum256(manifest); "sha256:"+hex.EncodeToString(sum[:]) != digest {
		t.Errorf("placed manifest is not the locked one")
	}
	// From the cache too.
	if err := os.RemoveAll(filepath.Join(filepath.Dir(lock), "chart-manifests")); err != nil {
		t.Fatal(err)
	}
	if rc := run([]string{"--chart-deps", "--lock", lock, "--cache", cache, chart}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	if again, err := os.ReadFile(filepath.Join(filepath.Dir(lock), "chart-manifests", "upstream-0.20.4.json")); err != nil || !bytes.Equal(again, manifest) {
		t.Errorf("manifest from the cache %q, %v", again, err)
	}

	// Another digest in the lock is refused.
	other := "sha256:" + strings.Repeat("0", 64)
	lock = writeLock(t, chartEntryYAML("upstream", "upstream", "0.20.4", repo, other))
	errb.Reset()
	if rc := run([]string{"--chart-deps", "--lock", lock, "--cache", t.TempDir(), writeChart(t, "  - name: upstream\n    version: 0.20.4\n    repository: "+repo+"\n")}, &out, &errb); rc != 1 {
		t.Errorf("a manifest digest other than the locked one was accepted: %s", errb.String())
	}
}
