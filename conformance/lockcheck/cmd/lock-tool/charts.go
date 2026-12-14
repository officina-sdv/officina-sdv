// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"
)

// chartDependency is one dependency of a chart's Chart.yaml.
type chartDependency struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Repository string `json:"repository"`
}

// lockedChart is a chart entry of the lock.
type lockedChart struct {
	entry
	Chart struct {
		Name string `json:"name"`
	} `json:"chart"`
}

func sameVersion(a, b string) bool { return strings.TrimPrefix(a, "v") == strings.TrimPrefix(b, "v") }

func sameRepository(a, b string) bool {
	return strings.TrimSuffix(a, "/") == strings.TrimSuffix(b, "/")
}

// findChart returns the lock entry of a chart dependency: kind chart, the
// same chart name, version and repository.
func findChart(lockPath string, dep chartDependency) (lockedChart, error) {
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return lockedChart{}, fmt.Errorf("component lock not readable: %w", err)
	}
	var lf struct {
		Components []lockedChart `json:"components"`
	}
	if err := yaml.Unmarshal(data, &lf); err != nil {
		return lockedChart{}, fmt.Errorf("component lock %s: %w", lockPath, err)
	}
	for _, c := range lf.Components {
		name := c.Chart.Name
		if name == "" {
			name = c.Name
		}
		if c.Kind == "chart" && name == dep.Name && sameVersion(c.Version, dep.Version) && sameRepository(c.Source, dep.Repository) {
			return c, nil
		}
	}
	return lockedChart{}, fmt.Errorf("chart %s %s from %s is not in the component lock", dep.Name, dep.Version, dep.Repository)
}

// chartURL resolves the archive URL of a chart version from the repository
// index.
func chartURL(repo, name, version string) (string, error) {
	data, err := download(strings.TrimSuffix(repo, "/") + "/index.yaml")
	if err != nil {
		return "", err
	}
	var idx struct {
		Entries map[string][]struct {
			Version string   `json:"version"`
			URLs    []string `json:"urls"`
		} `json:"entries"`
	}
	if err := yaml.Unmarshal(data, &idx); err != nil {
		return "", fmt.Errorf("index of %s: %w", repo, err)
	}
	// Some repositories publish a version with and without a leading "v" as
	// two archives: an exact match wins.
	for _, exact := range []bool{true, false} {
		for _, e := range idx.Entries[name] {
			match := e.Version == version
			if !exact {
				match = sameVersion(e.Version, version)
			}
			if !match || len(e.URLs) == 0 {
				continue
			}
			u, err := url.Parse(e.URLs[0])
			if err != nil {
				return "", err
			}
			base, err := url.Parse(strings.TrimSuffix(repo, "/") + "/")
			if err != nil {
				return "", err
			}
			return base.ResolveReference(u).String(), nil
		}
	}
	return "", fmt.Errorf("index of %s has no %s %s", repo, name, version)
}

// lockedArchive returns the archive of a locked chart, from the cache when a
// copy with the locked SHA-256 is there, else downloaded and verified.
func lockedArchive(c lockedChart, dep chartDependency, cache string) ([]byte, error) {
	if isOCI(c.Source) {
		return ociChartArchive(c, dep, cache)
	}
	want, ok := strings.CutPrefix(c.Digest, "sha256:")
	if !ok || len(want) != 64 {
		return nil, fmt.Errorf("lock entry %s has no sha256 digest", c.Name)
	}
	cached := filepath.Join(cache, c.Name+"-"+strings.TrimPrefix(c.Version, "v")+".tgz")
	if data, err := os.ReadFile(cached); err == nil && sha256Hex(data) == want {
		return data, nil
	}
	u, err := chartURL(c.Source, dep.Name, dep.Version)
	if err != nil {
		return nil, err
	}
	data, err := download(u)
	if err != nil {
		return nil, err
	}
	if got := sha256Hex(data); got != want {
		return nil, fmt.Errorf("SHA-256 of %s is %s, the lock records %s", u, got, want)
	}
	if err := os.MkdirAll(cache, 0o750); err != nil {
		return nil, err
	}
	if err := os.WriteFile(cached, data, 0o600); err != nil {
		return nil, err
	}
	return data, nil
}

// chartDeps places the locked archive of every dependency of the chart in
// its charts/ directory, where it is committed. A dependency that is not in the
// lock, or whose archive does not match the lock, is refused.
func chartDeps(lockPath, chartDir, cache string) error {
	data, err := os.ReadFile(filepath.Join(chartDir, "Chart.yaml"))
	if err != nil {
		return err
	}
	var ch struct {
		Dependencies []chartDependency `json:"dependencies"`
	}
	if err := yaml.Unmarshal(data, &ch); err != nil {
		return fmt.Errorf("%s/Chart.yaml: %w", chartDir, err)
	}
	if len(ch.Dependencies) == 0 {
		return nil
	}
	dir := filepath.Join(chartDir, "charts")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, dep := range ch.Dependencies {
		c, err := findChart(lockPath, dep)
		if err != nil {
			return err
		}
		archive, err := lockedArchive(c, dep, cache)
		if err != nil {
			return err
		}
		name := dep.Name + "-" + dep.Version + ".tgz"
		keep[name] = true
		if err := os.WriteFile(filepath.Join(dir, name), archive, 0o600); err != nil {
			return err
		}
		if isOCI(c.Source) {
			// The lock records the manifest digest: the manifest, next to
			// the lock, lets the checks verify the archive offline.
			manifest, err := ociChartManifest(c, dep, cache)
			if err != nil {
				return err
			}
			mdir := filepath.Join(filepath.Dir(lockPath), "chart-manifests")
			if err := os.MkdirAll(mdir, 0o750); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(mdir, dep.Name+"-"+dep.Version+".json"), manifest, 0o600); err != nil {
				return err
			}
		}
	}
	// Archives of earlier versions would be rendered too: remove them.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".tgz") && !keep[e.Name()] {
			if err := root.Remove(e.Name()); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// addonCharts are the stage-1 add-ons installed from chart archives.
var addonCharts = []string{"cilium", "coredns", "metrics-server"}

// addonArchivesTo places the locked archive of every stage-1 add-on chart as
// <dir>/<add-on>/chart.tgz and the locked Gateway API CRD manifest as
// <dir>/gateway-api-crds/standard-install.yaml, each verified against the
// lock, the way the deployer image carries them.
func addonArchivesTo(lockPath, dir, cache string) error {
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return fmt.Errorf("component lock not readable: %w", err)
	}
	var lf struct {
		Components []lockedChart `json:"components"`
	}
	if err := yaml.Unmarshal(data, &lf); err != nil {
		return err
	}
	byName := map[string]lockedChart{}
	for _, c := range lf.Components {
		byName[c.Name] = c
	}
	for _, name := range addonCharts {
		c, ok := byName[name]
		if !ok || c.Kind != "chart" {
			return fmt.Errorf("chart %s is not in the component lock", name)
		}
		chartName := c.Chart.Name
		if chartName == "" {
			chartName = c.Name
		}
		archive, err := lockedArchive(c, chartDependency{Name: chartName, Version: c.Version, Repository: c.Source}, cache)
		if err != nil {
			return err
		}
		if err := writeAddon(dir, name, "chart.tgz", archive); err != nil {
			return err
		}
	}
	crds, ok := byName["gateway-api-crds"]
	if !ok {
		return errors.New("gateway-api-crds is not in the component lock")
	}
	want, ok := strings.CutPrefix(crds.Digest, "sha256:")
	if !ok || len(want) != 64 {
		return errors.New("lock entry gateway-api-crds has no sha256 digest")
	}
	manifest, err := verifiedDownload(crds.Source, want, cache)
	if err != nil {
		return err
	}
	return writeAddon(dir, "gateway-api-crds", "standard-install.yaml", manifest)
}

func writeAddon(dir, addon, file string, data []byte) error {
	d := filepath.Join(dir, addon)
	if err := os.MkdirAll(d, 0o750); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(d, file), data, 0o600)
}
