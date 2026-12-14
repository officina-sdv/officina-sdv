// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"
)

// RuleChartDependency is the rule of a chart dependency archive that is
// missing, not in Git, not the locked one, or not a dependency at all.
const RuleChartDependency = "chart-dependency"

// CheckChartDependencies checks that every dependency in a Chart.yaml under
// charts/ is committed: Argo CD renders the charts from Git and its
// repository server reaches only the Git host, so it never downloads a
// dependency. The archive charts/<name>-<version>.tgz next to the Chart.yaml
// must be in Git and have the SHA-256 of the dependency's lock entry, and no
// other archive may be there.
func CheckChartDependencies(root string) ([]Finding, error) {
	data, err := os.ReadFile(filepath.Join(root, LockFile))
	if err != nil {
		return nil, fmt.Errorf("component lock not readable: %w", err)
	}
	var lock Lock
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("%s: %w", LockFile, err)
	}
	tracked, err := gitFiles(root, "charts")
	if err != nil {
		return nil, err
	}
	var chartFiles []string
	err = filepath.WalkDir(filepath.Join(root, "charts"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return fs.SkipAll
			}
			return err
		}
		if !d.IsDir() && d.Name() == "Chart.yaml" {
			chartFiles = append(chartFiles, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(chartFiles)
	var findings []Finding
	for _, cf := range chartFiles {
		fs, err := checkChartDependencies(root, cf, lock, tracked)
		if err != nil {
			return nil, err
		}
		findings = append(findings, fs...)
	}
	return findings, nil
}

func checkChartDependencies(root, chartFile string, lock Lock, tracked map[string]bool) ([]Finding, error) {
	data, err := os.ReadFile(chartFile)
	if err != nil {
		return nil, err
	}
	var ch struct {
		Dependencies []struct {
			Name       string `json:"name"`
			Version    string `json:"version"`
			Repository string `json:"repository"`
		} `json:"dependencies"`
	}
	relChart, _ := filepath.Rel(root, filepath.Dir(chartFile))
	relChart = filepath.ToSlash(relChart)
	if err := yaml.Unmarshal(data, &ch); err != nil {
		return []Finding{{Rule: RuleChartDependency, Message: relChart + "/Chart.yaml: " + err.Error()}}, nil
	}
	var findings []Finding
	add := func(component, msg string) {
		findings = append(findings, Finding{Component: component, Rule: RuleChartDependency, Message: msg})
	}
	want := map[string]bool{}
	for _, dep := range ch.Dependencies {
		name := dep.Name + "-" + dep.Version + ".tgz"
		rel := relChart + "/charts/" + name
		want[name] = true
		c, ok := lockedChartOf(lock, dep.Name, dep.Version, dep.Repository)
		if !ok {
			add(dep.Name, fmt.Sprintf("%s: dependency %s %s from %s is not in the component lock", relChart, dep.Name, dep.Version, dep.Repository))
			continue
		}
		archive, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if errors.Is(err, fs.ErrNotExist) {
			add(c.Name, rel+" is missing: commit the locked archive (make chart-deps places it)")
			continue
		}
		if err != nil {
			return nil, err
		}
		if !tracked[rel] {
			add(c.Name, rel+" is not in Git: Argo CD renders the chart from Git and cannot download it")
		}
		want := c.Digest
		if strings.HasPrefix(c.Source, "oci://") {
			// The lock records the manifest digest: the committed manifest
			// names the archive's digest in its Helm chart layer.
			layer, msgs, err := ociChartLayer(root, c, dep.Name+"-"+dep.Version, tracked)
			if err != nil {
				return nil, err
			}
			for _, m := range msgs {
				add(c.Name, m)
			}
			if layer == "" {
				continue
			}
			want = layer
		}
		if got := sha256Of(archive); got != want {
			add(c.Name, fmt.Sprintf("%s has %s and does not match the lock (%s)", rel, got, want))
		}
	}
	// Helm renders every archive in charts/: one that is not a dependency of
	// the Chart.yaml (an earlier version, say) is refused.
	entries, err := os.ReadDir(filepath.Join(filepath.Dir(chartFile), "charts"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".tgz") && !want[e.Name()] {
			add("", relChart+"/charts/"+e.Name()+" is not a dependency in "+relChart+"/Chart.yaml")
		}
	}
	return findings, nil
}

// ChartManifestDir holds the committed OCI manifests of the chart
// dependencies from OCI repositories, next to the lock.
const ChartManifestDir = "charts/officina-sdv/chart-manifests"

const helmChartLayer = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"

func sha256Of(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ociChartLayer reads the committed manifest of an OCI chart dependency,
// checks it against the lock and returns the digest of its Helm chart layer;
// an empty digest comes with the findings that stop the archive check.
func ociChartLayer(root string, c Component, base string, tracked map[string]bool) (string, []string, error) {
	rel := ChartManifestDir + "/" + base + ".json"
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if errors.Is(err, fs.ErrNotExist) {
		return "", []string{rel + " is missing: commit the locked manifest (make chart-deps places it)"}, nil
	}
	if err != nil {
		return "", nil, err
	}
	var msgs []string
	if !tracked[rel] {
		msgs = append(msgs, rel+" is not in Git")
	}
	if got := sha256Of(data); got != c.Digest {
		return "", append(msgs, fmt.Sprintf("%s has %s and is not the locked manifest (%s)", rel, got, c.Digest)), nil
	}
	var m struct {
		Layers []struct {
			MediaType string `json:"mediaType"`
			Digest    string `json:"digest"`
		} `json:"layers"`
	}
	if err := yaml.Unmarshal(data, &m); err != nil {
		return "", append(msgs, rel+": "+err.Error()), nil
	}
	for _, l := range m.Layers {
		if l.MediaType == helmChartLayer {
			return l.Digest, msgs, nil
		}
	}
	return "", append(msgs, rel+": the manifest has no Helm chart layer"), nil
}

// lockedChartOf finds the lock entry of a chart dependency by chart name,
// version (with or without a leading "v") and repository.
func lockedChartOf(lock Lock, name, version, repository string) (Component, bool) {
	for _, c := range lock.Components {
		n := ""
		if c.Chart != nil {
			n = c.Chart.Name
		}
		if n == "" {
			n = c.Name
		}
		if c.Kind == "chart" && n == name &&
			strings.TrimPrefix(c.Version, "v") == strings.TrimPrefix(version, "v") &&
			strings.TrimSuffix(c.Source, "/") == strings.TrimSuffix(repository, "/") {
			return c, true
		}
	}
	return Component{}, false
}

// gitFiles lists the files Git tracks under dir of the repository at root.
func gitFiles(root, dir string) (map[string]bool, error) {
	cmd := exec.Command("git", "-C", root, "ls-files", "-z", "--", dir)
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, fmt.Errorf("git ls-files in %s: %w: %s", root, err, strings.TrimSpace(string(ee.Stderr)))
		}
		return nil, fmt.Errorf("git ls-files in %s: %w", root, err)
	}
	files := map[string]bool{}
	for _, f := range strings.Split(string(out), "\x00") {
		if f != "" {
			files[f] = true
		}
	}
	return files, nil
}
