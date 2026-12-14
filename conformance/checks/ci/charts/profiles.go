// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/officina-sdv/officina-sdv/bootloader/profiles"
)

// Profile value sets: the small profile only with conformance, the others
// with and without (five sets).
var profileSets = []struct {
	profile     string
	conformance bool
}{
	{profiles.Small, true},
	{profiles.Minimum, false}, {profiles.Minimum, true},
	{profiles.Reference, false}, {profiles.Reference, true},
}

// ProfileClusterRolePath is the file of the controller's rules that only a
// profile renders; profiles change values only, so each is expected empty.
func ProfileClusterRolePath(profile string) string {
	return "bootloader/tofu/stage3-foundation/values/argocd-clusterrole-profile-" + profile + ".yaml"
}

// componentDefaults returns the values file that holds the defaults of a
// component of a profile file: a chart of the repository, or a values file
// of the stage-2 or stage-3 module.
func componentDefaults(repoRoot, component string) (string, bool) {
	for _, rel := range []string{
		"charts/" + component + "/values.yaml",
		"charts/platform/" + component + "/values.yaml",
		"bootloader/tofu/stage2-cluster-infra/values/" + component + ".yaml",
		"bootloader/tofu/stage3-foundation/values/" + component + ".yaml",
	} {
		if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(rel))); err == nil {
			return rel, true
		}
	}
	return "", false
}

func readYAMLMap(path string) (map[string]any, error) {
	data, err := os.ReadFile(path) //nolint:gosec // a file of the repository
	if err != nil {
		return nil, err
	}
	var v map[string]any
	if err := yaml.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	if v == nil {
		v = map[string]any{}
	}
	return v, nil
}

// equalValues compares two decoded values, numbers by value.
func equalValues(a, b any) bool {
	ja, ea := yaml.Marshal(a)
	jb, eb := yaml.Marshal(b)
	return ea == nil && eb == nil && bytes.Equal(ja, jb)
}

// compareLeaves reports every leaf of overlay that equals the default at
// the same path or has no default there. Lists are leaves. An empty mapping
// as the default (resources: {}) is an object that the chart leaves unset,
// as its upstream chart does: every key a profile sets below it differs
// from the default.
func compareLeaves(file, path string, overlay, defaults any, findings *[]string) {
	om, ok := overlay.(map[string]any)
	dm, isMap := defaults.(map[string]any)
	if !ok {
		switch {
		case defaults == nil:
			*findings = append(*findings, fmt.Sprintf("%s: %s has no default", file, path))
		case isMap:
			*findings = append(*findings, fmt.Sprintf("%s: %s replaces the default mapping with a value", file, path))
		case equalValues(overlay, defaults):
			*findings = append(*findings, fmt.Sprintf("%s: %s equals the default", file, path))
		}
		return
	}
	if defaults != nil && !isMap {
		*findings = append(*findings, fmt.Sprintf("%s: %s has no default map", file, path))
		return
	}
	if isMap && len(dm) == 0 {
		return
	}
	keys := make([]string, 0, len(om))
	for k := range om {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		var d any
		if dm != nil {
			d = dm[k]
		}
		compareLeaves(file, path+"."+k, om[k], d, findings)
	}
}

// CheckProfiles checks the profile files of the repository: every profile
// has its file, minimum.yaml holds no value, and every value of a profile
// differs from its default and has one (the defaults are the single source
// of every value).
func CheckProfiles(repoRoot string) []string {
	dir := filepath.Join(repoRoot, filepath.FromSlash(profiles.Dir))
	var findings []string
	defaults, err := readYAMLMap(filepath.Join(dir, profiles.DefaultsFile))
	if err != nil {
		return []string{fmt.Sprintf("%s/%s: %s", profiles.Dir, profiles.DefaultsFile, missing(err))}
	}
	for _, p := range profiles.Names {
		file := p + ".yaml"
		v, err := readYAMLMap(filepath.Join(dir, file))
		if err != nil {
			findings = append(findings, fmt.Sprintf("%s/%s: %s", profiles.Dir, file, missing(err)))
			continue
		}
		if p == profiles.Minimum {
			if len(v) != 0 {
				findings = append(findings, profiles.Dir+"/minimum.yaml must hold no value: the minimum profile is the defaults")
			}
			continue
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, section := range keys {
			switch section {
			case "preflight", "checks":
				compareLeaves(file, section, v[section], defaults[section], &findings)
			case "components":
				findings = append(findings, checkComponents(repoRoot, file, v[section])...)
			default:
				findings = append(findings, fmt.Sprintf("%s: %s is not a profile section (preflight, components, checks)", file, section))
			}
		}
	}
	return findings
}

func missing(err error) string {
	if errors.Is(err, fs.ErrNotExist) {
		return "missing"
	}
	return err.Error()
}

// invariants are component values that every profile keeps.
var invariants = []struct {
	component string
	path      []string
	want      int
	what      string
}{
	{"openbao", []string{"server", "ha", "replicas"}, 3, "three OpenBao Raft members"},
	{"object-store", []string{"ceph", "mons"}, 3, "three Ceph monitors"},
	{"object-store", []string{"objectStore", "replicas"}, 3, "pools of size 3"},
}

func checkComponents(repoRoot, file string, v any) []string {
	comps, ok := v.(map[string]any)
	if !ok {
		return []string{file + ": components must be a mapping"}
	}
	var findings []string
	names := make([]string, 0, len(comps))
	for k := range comps {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		rel, ok := componentDefaults(repoRoot, name)
		if !ok {
			findings = append(findings, fmt.Sprintf("%s: components.%s has no default (no chart or module values file of that name)", file, name))
			continue
		}
		defaults, err := readYAMLMap(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		if err != nil {
			findings = append(findings, fmt.Sprintf("%s: %v", rel, err))
			continue
		}
		compareLeaves(file, "components."+name, comps[name], defaults, &findings)
		overlay, _ := comps[name].(map[string]any)
		eff := profiles.MergeValues(defaults, overlay)
		for _, inv := range invariants {
			if inv.component != name {
				continue
			}
			if got, ok := lookup(eff, inv.path); ok && !equalValues(got, inv.want) {
				findings = append(findings, fmt.Sprintf("%s: components.%s.%s is %v; every profile keeps %s", file, name, strings.Join(inv.path, "."), got, inv.what))
			}
		}
	}
	return findings
}

func lookup(m map[string]any, path []string) (any, bool) {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = mm[p]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// profileValuesFiles writes, per chart, the values a lab of the profile
// passes to it: to the root chart its component values (components), which
// the root chart passes to each platform chart over the chart's own values;
// to a platform chart its own component values (components.<chart>), as its
// Application carries them. No other chart sees the profile, so a chart's
// own values key named like a component (components.workflows of the
// workflows chart) is never confused with the profile's.
func profileValuesFiles(repoRoot, profile string, charts []string) (map[string][]string, func(), error) {
	p, err := profiles.LoadProfile(filepath.Join(repoRoot, filepath.FromSlash(profiles.Dir)), profile)
	if err != nil {
		return nil, func() {}, err
	}
	dir, err := os.MkdirTemp("", "officina-profile-values-")
	if err != nil {
		return nil, func() {}, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	out := map[string][]string{}
	for i, chart := range charts {
		values := map[string]any{}
		switch {
		case chart == rootChart:
			values = map[string]any{"components": p.Components}
		case strings.HasPrefix(chart, "charts/platform/"):
			if c, ok := p.Components[strings.TrimPrefix(chart, "charts/platform/")].(map[string]any); ok {
				values = c
			}
		}
		data, err := yaml.Marshal(values)
		if err != nil {
			cleanup()
			return nil, func() {}, err
		}
		// One directory per chart, each file named after the profile.
		sub := filepath.Join(dir, fmt.Sprint(i))
		if err := os.Mkdir(sub, 0o700); err != nil {
			cleanup()
			return nil, func() {}, err
		}
		path := filepath.Join(sub, "profile-"+profile+".yaml")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			cleanup()
			return nil, func() {}, err
		}
		out[chart] = []string{path}
	}
	return out, cleanup, nil
}

// ProfileInvariants checks what a value set renders: three Ceph monitors,
// three OSDs (one per server) and pools of size 3.
func ProfileInvariants(manifests []byte) []string {
	var findings []string
	dec := yaml.NewDecoder(bytes.NewReader(manifests))
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			break
		}
		kind, _ := doc["kind"].(string)
		spec, _ := doc["spec"].(map[string]any)
		switch kind {
		case "CephCluster":
			if n, _ := lookup(spec, []string{"mon", "count"}); !equalValues(n, 3) {
				findings = append(findings, fmt.Sprintf("CephCluster renders %v monitors; every profile keeps three Ceph monitors", n))
			}
			all, _ := lookup(spec, []string{"storage", "useAllNodes"})
			nodes, _ := lookup(spec, []string{"storage", "nodes"})
			list, _ := nodes.([]any)
			if all != true && len(list) != 3 {
				findings = append(findings, fmt.Sprintf("CephCluster places OSDs on %d named nodes; every profile keeps three OSDs, one per server", len(list)))
			}
		case "CephObjectStore":
			for _, pool := range []string{"metadataPool", "dataPool"} {
				if n, _ := lookup(spec, []string{pool, "replicated", "size"}); !equalValues(n, 3) {
					findings = append(findings, fmt.Sprintf("CephObjectStore %s has size %v; every profile keeps pools of size 3", pool, n))
				}
			}
		}
	}
	return findings
}

// profileName matches a profile name written as a string in a template.
var profileName = regexp.MustCompile(`["'](small|minimum|reference)["']`)

// ProfileNameFindings lists the template and module files under charts/
// and bootloader/tofu/ that name a profile: templates read values only and
// never branch on the profile's name. The profile files and the profiles'
// rule files are exempt.
func ProfileNameFindings(repoRoot string) ([]string, error) {
	var findings []string
	for _, top := range []string{"charts", "bootloader/tofu"} {
		root := filepath.Join(repoRoot, filepath.FromSlash(top))
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(repoRoot, p)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if rel == profiles.Dir || d.Name() == ".terraform" || d.Name() == "sbom" {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasPrefix(d.Name(), "argocd-clusterrole-profile-") || slices.Contains([]string{".tgz", ".json"}, filepath.Ext(p)) {
				return nil
			}
			data, err := os.ReadFile(p) //nolint:gosec // a file of the repository
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(data), "\n") {
				if profileName.MatchString(line) {
					findings = append(findings, fmt.Sprintf("%s:%d names a profile: %s", rel, i+1, strings.TrimSpace(line)))
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return findings, nil
}
