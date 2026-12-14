// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// helmChartLayer is the media type of a Helm chart archive in an OCI
// artefact.
const helmChartLayer = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"

// isOCI reports whether a chart repository is an OCI registry.
func isOCI(repo string) bool { return strings.HasPrefix(repo, "oci://") }

// ociChartManifest returns the manifest of a chart locked from an OCI
// repository, the bytes whose SHA-256 is the locked digest, from the cache
// when a copy with that SHA-256 is there.
func ociChartManifest(c lockedChart, dep chartDependency, cache string) ([]byte, error) {
	want, ok := strings.CutPrefix(c.Digest, "sha256:")
	if !ok || len(want) != 64 {
		return nil, fmt.Errorf("lock entry %s has no sha256 digest", c.Name)
	}
	cached := filepath.Join(cache, c.Name+"-"+strings.TrimPrefix(c.Version, "v")+"-"+want[:16]+".json")
	if cache != "" {
		if data, err := os.ReadFile(cached); err == nil && sha256Hex(data) == want { //nolint:gosec // the tool's own cache
			return data, nil
		}
	}
	repo := strings.TrimSuffix(strings.TrimPrefix(c.Source, "oci://"), "/")
	ref, err := name.NewDigest(repo+"/"+dep.Name+"@"+c.Digest, name.Insecure)
	if err != nil {
		return nil, fmt.Errorf("chart %s: %w", c.Name, err)
	}
	desc, err := remote.Get(ref)
	if err != nil {
		return nil, fmt.Errorf("chart %s: %w", c.Name, err)
	}
	if got := sha256Hex(desc.Manifest); got != want {
		return nil, fmt.Errorf("chart %s: manifest SHA-256 %s, the lock records %s", c.Name, got, want)
	}
	if cache != "" {
		if err := os.MkdirAll(cache, 0o750); err != nil {
			return nil, err
		}
		if err := os.WriteFile(cached, desc.Manifest, 0o600); err != nil {
			return nil, err
		}
	}
	return desc.Manifest, nil
}

// ociChartArchive returns the archive of a chart locked from an OCI
// repository: the manifest is pulled by the locked digest (the registry
// verifies it) and its chart layer is returned. A cached copy is used only
// when it was stored under the same manifest digest.
func ociChartArchive(c lockedChart, dep chartDependency, cache string) ([]byte, error) {
	want, ok := strings.CutPrefix(c.Digest, "sha256:")
	if !ok || len(want) != 64 {
		return nil, fmt.Errorf("lock entry %s has no sha256 digest", c.Name)
	}
	cached := filepath.Join(cache, c.Name+"-"+strings.TrimPrefix(c.Version, "v")+"-"+want[:16]+".tgz")
	if cache != "" {
		if data, err := os.ReadFile(cached); err == nil { //nolint:gosec // the tool's own cache
			return data, nil
		}
	}
	repo := strings.TrimSuffix(strings.TrimPrefix(c.Source, "oci://"), "/")
	ref, err := name.NewDigest(repo+"/"+dep.Name+"@"+c.Digest, name.Insecure)
	if err != nil {
		return nil, fmt.Errorf("chart %s: %w", c.Name, err)
	}
	img, err := remote.Image(ref)
	if err != nil {
		return nil, fmt.Errorf("chart %s: %w", c.Name, err)
	}
	d, err := img.Digest()
	if err != nil {
		return nil, err
	}
	if d.String() != c.Digest {
		return nil, fmt.Errorf("chart %s: manifest digest %s, the lock records %s", c.Name, d, c.Digest)
	}
	layers, err := img.Layers()
	if err != nil {
		return nil, err
	}
	for _, l := range layers {
		mt, err := l.MediaType()
		if err != nil || string(mt) != helmChartLayer {
			continue
		}
		rc, err := l.Compressed()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(rc, 1<<30))
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		if cache != "" {
			if err := os.MkdirAll(cache, 0o750); err != nil {
				return nil, err
			}
			if err := os.WriteFile(cached, data, 0o600); err != nil {
				return nil, err
			}
		}
		return data, nil
	}
	return nil, fmt.Errorf("chart %s: the artefact has no Helm chart layer", c.Name)
}
