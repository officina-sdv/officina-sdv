// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"
)

// moduleCharts are the charts the OpenTofu modules install from
// <chart-archives>/<chart>/chart.tgz.
var moduleCharts = []string{"cert-manager", "openbao", "harbor", "external-secrets", "argo-cd"}

// deployerTools are the executables of the deployer image, installed from
// their lock entries.
var deployerTools = []string{"opentofu", "helm", "kubectl", "cosign", "crane"}

// providerTarget is the platform of the deployer image's OpenTofu providers.
const providerTarget = "linux_amd64"

// deployerInputs places every lock-verified input of the deployer image under
// root, laid out as the image's /usr/share/officina:
//
//	bootloader/addons/<add-on>/chart.tgz, gateway-api-crds/standard-install.yaml
//	chart-archives/<chart>/chart.tgz      charts of the OpenTofu modules
//	manifests/local-path-storage.yaml     local-path-provisioner release manifest
//	tofu-providers/<host>/<ns>/<type>/<v>/linux_amd64/   unpacked provider mirror
//	bin/<tool>                            tofu, helm, kubectl, cosign, crane
//	ansible/ansible-posix.tar.gz          the ansible.posix collection
//
// The providers are those of the modules' .terraform.lock.hcl files under
// modules; each package is fetched from its registry (registryBase replaces
// https://<host> when set) and must match a zh: hash of the lock file.
func deployerInputs(lockPath, root, cache, modules, registryBase string) error {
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
	lookup := func(name, kind string) (lockedChart, string, error) {
		c, ok := byName[name]
		if !ok || c.Kind != kind {
			return lockedChart{}, "", fmt.Errorf("%s %s is not in the component lock", kind, name)
		}
		want, ok := strings.CutPrefix(c.Digest, "sha256:")
		if !ok || len(want) != 64 {
			return lockedChart{}, "", fmt.Errorf("lock entry %s has no sha256 digest", name)
		}
		return c, want, nil
	}

	if err := addonArchivesTo(lockPath, filepath.Join(root, "bootloader", "addons"), cache); err != nil {
		return err
	}
	for _, name := range moduleCharts {
		c, _, err := lookup(name, "chart")
		if err != nil {
			return err
		}
		chartName := c.Chart.Name
		if chartName == "" {
			chartName = c.Name
		}
		archive, err := lockedArchive(c, chartDependency{Name: chartName, Version: c.Version, Repository: c.Source}, cache)
		if err != nil {
			return err
		}
		if err := writeAddon(filepath.Join(root, "chart-archives"), name, "chart.tgz", archive); err != nil {
			return err
		}
	}
	for _, f := range []struct{ entry, dir, file string }{
		{"local-path-provisioner-manifest", "manifests", "local-path-storage.yaml"},
		{"ansible-posix", "ansible", "ansible-posix.tar.gz"},
	} {
		c, want, err := lookup(f.entry, "binary")
		if err != nil {
			return err
		}
		content, err := verifiedDownload(c.Source, want, cache)
		if err != nil {
			return err
		}
		if err := writeAddon(root, f.dir, f.file, content); err != nil {
			return err
		}
	}
	bin := filepath.Join(root, "bin")
	for _, tool := range deployerTools {
		if _, _, err := lookup(tool, "binary"); err != nil {
			return err
		}
		if err := installTool(lockPath, tool, bin, cache); err != nil {
			return fmt.Errorf("%s: %w", tool, err)
		}
	}
	providers, err := moduleProviders(modules)
	if err != nil {
		return err
	}
	for _, p := range providers {
		if err := mirrorProvider(p, filepath.Join(root, "tofu-providers"), cache, registryBase); err != nil {
			return err
		}
	}
	return nil
}

// lockedProvider is one provider of a .terraform.lock.hcl file.
type lockedProvider struct {
	Address  string // registry.opentofu.org/hashicorp/helm
	Version  string
	ZipHash  map[string]bool // zh: hashes (SHA-256 of the provider packages)
	LockFile string
}

var (
	providerBlock = regexp.MustCompile(`(?s)provider\s+"([^"]+)"\s*\{(.*?)\n\}`)
	providerVer   = regexp.MustCompile(`(?m)^\s*version\s*=\s*"([^"]+)"`)
	providerZH    = regexp.MustCompile(`"zh:([0-9a-f]{64})"`)
)

// parseProviderLock reads the providers of a .terraform.lock.hcl file.
func parseProviderLock(p string) ([]lockedProvider, error) {
	data, err := os.ReadFile(p) //nolint:gosec // repository file
	if err != nil {
		return nil, err
	}
	var out []lockedProvider
	for _, m := range providerBlock.FindAllStringSubmatch(string(data), -1) {
		v := providerVer.FindStringSubmatch(m[2])
		if v == nil {
			return nil, fmt.Errorf("%s: provider %s has no version", p, m[1])
		}
		lp := lockedProvider{Address: m[1], Version: v[1], ZipHash: map[string]bool{}, LockFile: p}
		for _, h := range providerZH.FindAllStringSubmatch(m[2], -1) {
			lp.ZipHash[h[1]] = true
		}
		if len(strings.Split(lp.Address, "/")) != 3 {
			return nil, fmt.Errorf("%s: provider address %q is not <host>/<namespace>/<type>", p, lp.Address)
		}
		out = append(out, lp)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no provider", p)
	}
	return out, nil
}

// moduleProviders returns the providers of every module's lock file under
// dir; two modules that lock the same provider must lock the same version.
func moduleProviders(dir string) ([]lockedProvider, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*", ".terraform.lock.hcl"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no .terraform.lock.hcl under %s", dir)
	}
	byAddr := map[string]lockedProvider{}
	for _, f := range files {
		ps, err := parseProviderLock(f)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			prev, ok := byAddr[p.Address]
			if !ok {
				byAddr[p.Address] = p
				continue
			}
			if prev.Version != p.Version {
				return nil, fmt.Errorf("provider %s is locked at %s in %s and at %s in %s",
					p.Address, prev.Version, prev.LockFile, p.Version, p.LockFile)
			}
			// A package must be in every lock file that names the provider.
			for h := range prev.ZipHash {
				if !p.ZipHash[h] {
					delete(prev.ZipHash, h)
				}
			}
		}
	}
	out := make([]lockedProvider, 0, len(byAddr))
	for _, p := range byAddr {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out, nil
}

// mirrorProvider fetches the linux_amd64 package of a provider from its
// registry and extracts it in the unpacked layout of an OpenTofu filesystem
// mirror, which OpenTofu links to instead of copying into its data directory. The registry's checksum must be a zh: hash of the lock file, and
// the package must have that checksum.
func mirrorProvider(p lockedProvider, mirror, cache, registryBase string) error {
	parts := strings.Split(p.Address, "/")
	host, ns, typ := parts[0], parts[1], parts[2]
	base := registryBase
	if base == "" {
		base = "https://" + host
	}
	goos, goarch, _ := strings.Cut(providerTarget, "_")
	api := fmt.Sprintf("%s/v1/providers/%s/%s/%s/download/%s/%s", strings.TrimSuffix(base, "/"), ns, typ, p.Version, goos, goarch)
	data, err := download(api)
	if err != nil {
		return fmt.Errorf("provider %s %s: %w", p.Address, p.Version, err)
	}
	var meta struct {
		DownloadURL string `json:"download_url"`
		Shasum      string `json:"shasum"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return fmt.Errorf("provider %s %s: registry answer: %w", p.Address, p.Version, err)
	}
	if meta.DownloadURL == "" || meta.Shasum == "" {
		return fmt.Errorf("provider %s %s: the registry names no package", p.Address, p.Version)
	}
	if !p.ZipHash[meta.Shasum] {
		return fmt.Errorf("provider %s %s: package %s with SHA-256 %s is not recorded in %s",
			p.Address, p.Version, path.Base(meta.DownloadURL), meta.Shasum, filepath.Base(p.LockFile))
	}
	pkg, err := verifiedDownload(meta.DownloadURL, meta.Shasum, cache)
	if err != nil {
		return err
	}
	dir := filepath.Join(mirror, host, ns, typ, p.Version, providerTarget)
	if err := unzipTo(pkg, dir); err != nil {
		return fmt.Errorf("provider %s %s: %w", p.Address, p.Version, err)
	}
	return nil
}

// unzipTo extracts a provider package into dir (the unpacked mirror layout),
// keeping the executable bit and refusing any path outside dir.
func unzipTo(pkg []byte, dir string) error {
	zr, err := zip.NewReader(bytes.NewReader(pkg), int64(len(pkg)))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	for _, f := range zr.File {
		name := path.Clean(f.Name)
		if path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
			return fmt.Errorf("package entry %q is outside its directory", f.Name)
		}
		target := filepath.Join(dir, filepath.FromSlash(name))
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(rc, 1<<30))
		_ = rc.Close()
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if f.Mode().Perm()&0o111 != 0 {
			mode = 0o755
		}
		if err := os.WriteFile(target, data, mode); err != nil { //nolint:gosec // provider executables must be executable
			return err
		}
	}
	return nil
}
