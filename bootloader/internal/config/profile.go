// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"sigs.k8s.io/yaml"
)

// Lab profiles. A profile is a value set: the defaults (the minimum profile)
// with the profile's file merged over them.
const (
	ProfileSmall     = "small"
	ProfileMinimum   = "minimum"
	ProfileReference = "reference"
	DefaultProfile   = ProfileMinimum
)

// Profiles are the allowed profile names.
var Profiles = []string{ProfileSmall, ProfileMinimum, ProfileReference}

// Lab targets: the full deployer on servers, or the platform stages on an
// existing local kind cluster.
const (
	TargetServers = "servers"
	TargetKind    = "kind"
)

// What a hardware limit does when a server does not meet it.
const (
	LimitWarn   = "warn"
	LimitBlock  = "block"
	LimitIgnore = "ignore"
)

// ProfilesDir is the profile directory, relative to the repository root and
// to the deployer's share directory.
const ProfilesDir = "charts/officina-sdv/profiles"

// DefaultsFile holds the defaults that no chart or module holds.
const DefaultsFile = "defaults.yaml"

// PreflightMinimums are the server minimums of a profile. Memory compares
// with the total the kernel reports (MemTotal); sizes are partition sizes.
type PreflightMinimums struct {
	Cores           int    `json:"cores"`
	MinMemoryGiB    int    `json:"minMemoryGiB"`
	OSPartitionGiB  int    `json:"osPartitionGiB"`
	OfficinaDataGiB int    `json:"officinaDataGiB"`
	OfficinaCephGiB int    `json:"officinaCephGiB"`
	NonNVMe         string `json:"nonNvme"`
	LinkBelow10GbE  string `json:"linkBelow10GbE"`
}

// NotApplicable is a check, or a part of one, that does not apply to a lab.
type NotApplicable struct {
	Name   string `json:"name"`
	Part   string `json:"part,omitempty"`
	Reason string `json:"reason"`
	Detail string `json:"detail,omitempty"`
}

// Profile is the effective value set of a profile.
type Profile struct {
	Name string
	// Values are the defaults with the profile file merged over them.
	Values        map[string]any
	Preflight     PreflightMinimums
	Components    map[string]any
	NotApplicable []NotApplicable
}

// profileFile is the format of a profile file; every section is optional.
type profileFile struct {
	Preflight  *json.RawMessage `json:"preflight,omitempty"`
	Components map[string]any   `json:"components,omitempty"`
	Checks     *struct {
		NotApplicable []NotApplicable `json:"notApplicable"`
	} `json:"checks,omitempty"`
}

// preflightSection checks the types of a preflight section; every field is
// optional in a single file.
type preflightSection struct {
	Cores           *int    `json:"cores,omitempty"`
	MinMemoryGiB    *int    `json:"minMemoryGiB,omitempty"`
	OSPartitionGiB  *int    `json:"osPartitionGiB,omitempty"`
	OfficinaDataGiB *int    `json:"officinaDataGiB,omitempty"`
	OfficinaCephGiB *int    `json:"officinaCephGiB,omitempty"`
	NonNVMe         *string `json:"nonNvme,omitempty"`
	LinkBelow10GbE  *string `json:"linkBelow10GbE,omitempty"`
}

var limits = []string{LimitWarn, LimitBlock, LimitIgnore}

// readProfileFile reads and checks one profile file; errors name the file.
func readProfileFile(path string) (map[string]any, error) {
	data, err := os.ReadFile(path) //nolint:gosec // a file of the deployer's profile directory
	if err != nil {
		return nil, fmt.Errorf("profile file %s: %w", path, err)
	}
	j, err := yaml.YAMLToJSON(data)
	if err != nil {
		return nil, fmt.Errorf("profile file %s is not a valid YAML document: %w", path, err)
	}
	var f profileFile
	dec := json.NewDecoder(bytes.NewReader(j))
	dec.DisallowUnknownFields()
	if string(bytes.TrimSpace(j)) != "null" {
		if err := dec.Decode(&f); err != nil {
			return nil, fmt.Errorf("profile file %s: %w", path, err)
		}
	}
	if f.Preflight != nil {
		var p preflightSection
		pd := json.NewDecoder(bytes.NewReader(*f.Preflight))
		pd.DisallowUnknownFields()
		if err := pd.Decode(&p); err != nil {
			return nil, fmt.Errorf("profile file %s: preflight: %w", path, err)
		}
		for name, v := range map[string]*string{"nonNvme": p.NonNVMe, "linkBelow10GbE": p.LinkBelow10GbE} {
			if v != nil && !slices.Contains(limits, *v) {
				return nil, fmt.Errorf("profile file %s: preflight.%s %q must be one of warn, block, ignore", path, name, *v)
			}
		}
	}
	if f.Checks != nil {
		for i, n := range f.Checks.NotApplicable {
			if n.Name == "" || n.Reason == "" {
				return nil, fmt.Errorf("profile file %s: checks.notApplicable[%d] needs a name and a reason", path, i)
			}
		}
	}
	var m map[string]any
	if err := json.Unmarshal(j, &m); err != nil {
		return nil, fmt.Errorf("profile file %s: %w", path, err)
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

// LoadProfile reads the defaults and the file of a profile from dir and
// returns the effective values: the defaults with the profile file merged
// over them (MergeValues). A missing or malformed file is an error naming it.
func LoadProfile(dir, name string) (*Profile, error) {
	if !slices.Contains(Profiles, name) {
		return nil, fmt.Errorf("unknown profile %q; the profiles are small, minimum and reference", name)
	}
	defaults, err := readProfileFile(filepath.Join(dir, DefaultsFile))
	if err != nil {
		return nil, err
	}
	overlay, err := readProfileFile(filepath.Join(dir, name+".yaml"))
	if err != nil {
		return nil, err
	}
	values := MergeValues(defaults, overlay)
	j, err := json.Marshal(values)
	if err != nil {
		return nil, err
	}
	var eff struct {
		Preflight  PreflightMinimums `json:"preflight"`
		Components map[string]any    `json:"components"`
		Checks     struct {
			NotApplicable []NotApplicable `json:"notApplicable"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(j, &eff); err != nil {
		return nil, fmt.Errorf("profile %s: %w", name, err)
	}
	p := eff.Preflight
	if p.Cores <= 0 || p.MinMemoryGiB <= 0 || p.OSPartitionGiB <= 0 || p.OfficinaDataGiB <= 0 || p.OfficinaCephGiB <= 0 ||
		p.NonNVMe == "" || p.LinkBelow10GbE == "" {
		return nil, errors.New("profile file " + filepath.Join(dir, DefaultsFile) + ": the preflight section must set every minimum")
	}
	if eff.Components == nil {
		eff.Components = map[string]any{}
	}
	return &Profile{Name: name, Values: values, Preflight: p, Components: eff.Components, NotApplicable: eff.Checks.NotApplicable}, nil
}

// MergeValues returns base with overlay merged over it: maps merge key by
// key, scalars and lists replace. Neither input is changed. The deployer and
// the chart check use this function for every value set.
func MergeValues(base, overlay map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(overlay))
	for k, v := range base {
		out[k] = deepCopy(v)
	}
	for k, v := range overlay {
		bm, bok := out[k].(map[string]any)
		om, ook := v.(map[string]any)
		if bok && ook {
			out[k] = MergeValues(bm, om)
			continue
		}
		out[k] = deepCopy(v)
	}
	return out
}

func deepCopy(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return MergeValues(x, nil)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = deepCopy(e)
		}
		return out
	default:
		return v
	}
}
