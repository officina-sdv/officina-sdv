// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"go.yaml.in/yaml/v3"
)

const sbomDir = "charts/officina-sdv/sbom"

// scannerArgs builds the command line of a known SBOM scanner for a reference
// by digest. Unknown scanner names use the Trivy form.
var scannerArgs = map[string]func(ref, out string) []string{
	"trivy": func(ref, out string) []string {
		return []string{"image", "--format", "spdx-json", "--output", out, ref}
	},
	"syft": func(ref, out string) []string {
		return []string{ref, "-o", "spdx-json=" + out}
	},
}

func refuseCI(getenv func(string) string) error {
	if getenv("CI") == "true" {
		return errors.New("refused with CI=true: lock-resolve is maintainer tooling and never runs in public CI")
	}
	return nil
}

type resolver struct {
	ctx      context.Context
	c        *common
	http     *http.Client
	getenv   func(string) string
	stdout   io.Writer
	insecure map[string]bool
}

func cmdResolve(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	var c common
	var only multiFlag
	fs := newFlagSet("resolve", stderr, &c)
	fs.Var(&only, "only", "resolve only this entry (repeatable); every other entry is neither checked nor changed")
	if err := fs.Parse(args); err != nil {
		return usagef("%v", err)
	}
	if err := refuseCI(getenv); err != nil {
		return err
	}
	l, err := loadLock(c.path(c.lock))
	if err != nil {
		return err
	}
	comps, err := l.components()
	if err != nil {
		return err
	}
	r := &resolver{ctx: ctx, c: &c, http: &http.Client{Timeout: 10 * time.Minute}, getenv: getenv, stdout: stdout, insecure: map[string]bool{}}
	for _, h := range c.insecure {
		r.insecure[h] = true
	}

	selected := func(name string) bool { return len(only) == 0 || slices.Contains(only, name) }
	for _, n := range only {
		if !slices.ContainsFunc(comps, func(c component) bool { return c.Name == n }) {
			return fmt.Errorf("--only %s: no such lock entry", n)
		}
	}

	// First resolve every digest; nothing is written if one fails.
	var errs []error
	resolved := make([]string, len(comps))
	for i, comp := range comps {
		if !selected(comp.Name) {
			continue
		}
		d, err := r.digest(comp)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %w", comp.Name, err))
		case d == "":
		case comp.Digest != "" && comp.Digest != d:
			errs = append(errs, fmt.Errorf("%s: recorded digest %s differs from the resolved digest %s", comp.Name, comp.Digest, d))
		default:
			resolved[i] = d
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	for i, comp := range comps {
		if resolved[i] == "" {
			continue
		}
		if comp.Digest == "" {
			mapSet(l.items[i], "digest", resolved[i])
			_, _ = fmt.Fprintf(stdout, "%s: digest %s\n", comp.Name, resolved[i])
		}
		if comp.Kind != "image" || comp.BuiltFrom != "" {
			// Project images take the SBOM attached to their release (pin).
			continue
		}
		if r.sbomCurrent(comp) {
			continue
		}
		if err := r.writeSBOM(l, i, comp, resolved[i]); err != nil {
			return fmt.Errorf("%s: %w", comp.Name, err)
		}
	}
	return l.save()
}

func (r *resolver) sbomCurrent(comp component) bool {
	if comp.SBOM.Path == "" || comp.Digest == "" {
		return false
	}
	data, err := os.ReadFile(r.c.path(comp.SBOM.Path))
	return err == nil && sha256Hex(data) == comp.SBOM.SHA256
}

func (r *resolver) writeSBOM(l *lockFile, i int, comp component, digest string) error {
	_, scanner, err := l.find(r.c.scanner)
	if err != nil {
		return err
	}
	if scanner == nil {
		return fmt.Errorf("scanner %q is not in the lock", r.c.scanner)
	}
	exe, err := lookPath(r.c.scanner, r.getenv("PATH"))
	if err != nil {
		return err
	}
	rel := path.Join(sbomDir, comp.Name+".spdx.json")
	tmp, err := os.MkdirTemp("", "lock-resolve-sbom-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	out := filepath.Join(tmp, "sbom.json")
	build, ok := scannerArgs[r.c.scanner]
	if !ok {
		build = scannerArgs["trivy"]
	}
	ref := comp.Source + "@" + digest
	cmd := exec.CommandContext(r.ctx, exe, build(ref, out)...)
	cmd.Env = append(os.Environ(), "PATH="+r.getenv("PATH"))
	if msg, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("scanner %s on %s: %w\n%s", r.c.scanner, ref, err, msg)
	}
	data, err := os.ReadFile(out) //nolint:gosec // file written by the scanner in our temporary directory
	if err != nil {
		return fmt.Errorf("scanner wrote no SBOM: %w", err)
	}
	if err := writeFileAtomic(r.c.path(rel), data); err != nil {
		return err
	}
	sb := mapChild(l.items[i], "sbom")
	mapSet(sb, "path", rel)
	mapSet(sb, "sha256", sha256Hex(data))
	_, _ = fmt.Fprintf(r.stdout, "%s: sbom %s\n", comp.Name, rel)
	return nil
}

// digest resolves the digest of one entry; "" for kinds without a digest.
func (r *resolver) digest(comp component) (string, error) {
	switch comp.Kind {
	case "image":
		if comp.BuiltFrom != "" && comp.Digest != "" {
			// Project images are pinned by digest; check that it exists.
			return r.ociDigest(comp.Source + "@" + comp.Digest)
		}
		return r.ociDigest(comp.Source + ":" + comp.Version)
	case "chart":
		chart := comp.Chart.Name
		if chart == "" {
			chart = comp.Name
		}
		if rest, ok := strings.CutPrefix(comp.Source, "oci://"); ok {
			ref := strings.TrimSuffix(rest, "/")
			if path.Base(ref) != chart {
				ref += "/" + chart
			}
			return r.ociDigest(ref + ":" + comp.Version)
		}
		return r.chartArchiveDigest(comp.Source, chart, comp.Version)
	case "binary":
		data, err := r.get(comp.Source)
		if err != nil {
			return "", err
		}
		return "sha256:" + sha256Hex(data), nil
	default:
		return "", nil
	}
}

func (r *resolver) ociDigest(ref string) (string, error) {
	var opts []name.Option
	if host, _, _ := strings.Cut(ref, "/"); r.insecure[host] {
		opts = append(opts, name.Insecure)
	}
	pr, err := name.ParseReference(ref, opts...)
	if err != nil {
		return "", err
	}
	desc, err := remote.Head(pr, remote.WithContext(r.ctx))
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", ref, err)
	}
	return desc.Digest.String(), nil
}

func (r *resolver) chartArchiveDigest(repo, chart, version string) (string, error) {
	base := strings.TrimSuffix(repo, "/") + "/"
	data, err := r.get(base + "index.yaml")
	if err != nil {
		return "", err
	}
	var index struct {
		Entries map[string][]struct {
			Version string   `yaml:"version"`
			URLs    []string `yaml:"urls"`
			Digest  string   `yaml:"digest"`
		} `yaml:"entries"`
	}
	if err := yaml.Unmarshal(data, &index); err != nil {
		return "", fmt.Errorf("chart index: %w", err)
	}
	for _, e := range index.Entries[chart] {
		if e.Version != version || len(e.URLs) == 0 {
			continue
		}
		u, err := url.Parse(e.URLs[0])
		if err != nil {
			return "", err
		}
		b, _ := url.Parse(base)
		archive, err := r.get(b.ResolveReference(u).String())
		if err != nil {
			return "", err
		}
		sum := sha256Hex(archive)
		if e.Digest != "" && e.Digest != sum {
			return "", fmt.Errorf("chart %s %s: archive SHA-256 %s differs from the repository index %s", chart, version, sum, e.Digest)
		}
		return "sha256:" + sum, nil
	}
	return "", fmt.Errorf("chart %s version %s not in %sindex.yaml", chart, version, base)
}

func (r *resolver) get(u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(r.ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// lookPath finds an executable in the given PATH value.
func lookPath(file, pathEnv string) (string, error) {
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		p := filepath.Join(dir, file)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found on PATH", file)
}
