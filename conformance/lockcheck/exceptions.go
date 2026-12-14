// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/schemas"
	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// ExceptionsFinding is one reason why an exception list is refused.
type ExceptionsFinding struct {
	// File is the path of the file the finding is about.
	File string
	// Field names the offending entry or field.
	Field string
	// Reason says what is wrong.
	Reason string
}

func (f ExceptionsFinding) String() string {
	s := f.File
	if f.Field != "" {
		s += ": " + f.Field
	}
	return s + ": " + f.Reason
}

// ExceptionsInput names the files ci.exceptions reads and the date it uses for
// expiry checks.
type ExceptionsInput struct {
	Lock           string
	Bootstrap      string
	Vulnerability  string
	ManagedSecrets string
	Today          time.Time
}

// ExceptionsInputFor returns the input for a repository checkout.
func ExceptionsInputFor(root string, today time.Time) ExceptionsInput {
	return ExceptionsInput{
		Lock:           filepath.Join(root, "charts", "officina-sdv", "components.lock.yaml"),
		Bootstrap:      filepath.Join(root, "charts", "officina-sdv", "bootstrap-exceptions.yaml"),
		Vulnerability:  filepath.Join(root, "charts", "officina-sdv", "vulnerability-exceptions.yaml"),
		ManagedSecrets: filepath.Join(root, "charts", "platform", "handshake", "managed-secrets.yaml"),
		Today:          today,
	}
}

// exceptionsMaxDays is the longest time a vulnerability exception may run.
const exceptionsMaxDays = 90

// exceptionsPools are the pools of the node-pool scheme.
var exceptionsPools = map[string]bool{
	"platform": true, "storage": true, "build": true, "rbe": true,
	"vecu": true, "sim": true, "rt-hil": true, "ai": true,
}

// exceptionsRead reads a file. A missing file is a finding, not an error.
func exceptionsRead(path string) ([]byte, *ExceptionsFinding, error) {
	data, err := os.ReadFile(path) //nolint:gosec // paths name repository files
	if errors.Is(err, fs.ErrNotExist) {
		return nil, &ExceptionsFinding{File: path, Reason: "file is missing"}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return data, nil, nil
}

// exceptionsSchema validates data against a schema and turns every violation
// into a finding. A document that is not YAML is one finding.
func exceptionsSchema(path, schema string, data []byte) []ExceptionsFinding {
	err := schemas.ValidateYAML(schema, data)
	if err == nil {
		return nil
	}
	vs := schemas.Violations(err)
	if len(vs) == 0 {
		return []ExceptionsFinding{{File: path, Reason: err.Error()}}
	}
	out := make([]ExceptionsFinding, 0, len(vs))
	for _, v := range vs {
		field := v.Path
		if field == "" {
			field = "/"
		}
		out = append(out, ExceptionsFinding{File: path, Field: field, Reason: v.Message})
	}
	return out
}

type exceptionsLockEntry struct {
	Name               string `json:"name"`
	BootstrapException bool   `json:"bootstrapException"`
}

// exceptionsLock reads the component lock: name to bootstrapException flag.
func exceptionsLock(path string) (map[string]bool, *ExceptionsFinding, error) {
	data, missing, err := exceptionsRead(path)
	if err != nil || missing != nil {
		return nil, missing, err
	}
	var lock struct {
		Components []exceptionsLockEntry `json:"components"`
	}
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return nil, &ExceptionsFinding{File: path, Reason: "not a component lock: " + err.Error()}, nil
	}
	out := make(map[string]bool, len(lock.Components))
	for _, c := range lock.Components {
		out[c.Name] = c.BootstrapException
	}
	return out, nil, nil
}

// exceptionsLockedImages reads, for every component of the lock, the
// "source@digest" references the lock pins for it: its own for an image, its
// chart's images for a chart.
func exceptionsLockedImages(path string) (map[string][]string, error) {
	data, missing, err := exceptionsRead(path)
	if err != nil || missing != nil {
		return nil, err
	}
	var lock struct {
		Components []struct {
			Name   string `json:"name"`
			Kind   string `json:"kind"`
			Source string `json:"source"`
			Digest string `json:"digest"`
			Chart  struct {
				Images []string `json:"images"`
			} `json:"chart"`
		} `json:"components"`
	}
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return nil, nil // reported by exceptionsLock
	}
	refs := map[string]string{}
	for _, c := range lock.Components {
		if c.Kind == "image" && c.Source != "" && c.Digest != "" {
			refs[c.Name] = c.Source + "@" + c.Digest
		}
	}
	out := map[string][]string{}
	for _, c := range lock.Components {
		if ref, ok := refs[c.Name]; ok {
			out[c.Name] = append(out[c.Name], ref)
		}
		for _, img := range c.Chart.Images {
			if ref, ok := refs[img]; ok {
				out[c.Name] = append(out[c.Name], ref)
			}
		}
	}
	return out, nil
}

type bootstrapList struct {
	Signature []struct {
		Component    string   `json:"component"`
		Namespace    string   `json:"namespace"`
		PinnedImages []string `json:"pinnedImages"`
	} `json:"signature"`
	PodSecurity []struct {
		Namespace  string         `json:"namespace"`
		Placement  map[string]any `json:"placement"`
		Components []struct {
			Name string `json:"name"`
			Pods *struct {
				OwnerKind string `json:"ownerKind"`
			} `json:"pods"`
			Placement *struct {
				Nodes     string `json:"nodes"`
				NodePool  string `json:"nodePool"`
				Successor string `json:"successor"`
			} `json:"placement"`
		} `json:"components"`
	} `json:"podSecurity"`
}

// BootstrapCheck checks the bootstrap exception list against its schema and
// the component lock.
func BootstrapCheck(path, lockPath string) ([]ExceptionsFinding, error) {
	data, missing, err := exceptionsRead(path)
	if err != nil {
		return nil, err
	}
	if missing != nil {
		return []ExceptionsFinding{*missing}, nil
	}
	findings := exceptionsSchema(path, "bootstrap-exceptions", data)
	var list bootstrapList
	if err := yaml.Unmarshal(data, &list); err != nil {
		return append(findings, ExceptionsFinding{File: path, Reason: "not a bootstrap exception list: " + err.Error()}), nil
	}
	add := func(field, format string, args ...any) {
		findings = append(findings, ExceptionsFinding{File: path, Field: field, Reason: fmt.Sprintf(format, args...)})
	}

	for _, ps := range list.PodSecurity {
		nsField := fmt.Sprintf("podSecurity[%s]", ps.Namespace)
		if ps.Placement != nil {
			add(nsField, "placement belongs on each component, not on the namespace")
		}
		for _, c := range ps.Components {
			field := fmt.Sprintf("%s.components[%s]", nsField, c.Name)
			if c.Pods == nil {
				add(field, "pods matcher missing: the component's pods cannot be recognised")
			}
			p := c.Placement
			if p == nil {
				add(field, "placement missing")
				continue
			}
			switch p.Nodes {
			case "shared":
				if p.Successor == "" {
					add(field, "shared placement needs a successor")
				}
			case "dedicated":
				if p.NodePool == "" {
					add(field, "dedicated placement needs a nodePool")
				}
			case "node-level":
				if ps.Namespace != "kube-system" {
					add(field, "node-level placement is allowed only in kube-system, not in %s", ps.Namespace)
				}
				if c.Pods != nil && c.Pods.OwnerKind != "DaemonSet" {
					add(field, "node-level placement is allowed only for a DaemonSet, not a %s", c.Pods.OwnerKind)
				}
			}
			if p.Successor != "" && p.Successor != "control-plane" && !exceptionsPools[p.Successor] {
				add(field, "successor %q is neither a pool of the node-pool scheme nor control-plane", p.Successor)
			}
			if p.NodePool != "" && !exceptionsPools[p.NodePool] {
				add(field, "nodePool %q is not a pool of the node-pool scheme", p.NodePool)
			}
		}
	}

	lock, lockMissing, err := exceptionsLock(lockPath)
	if err != nil {
		return nil, err
	}
	if lockMissing != nil {
		return append(findings, *lockMissing), nil
	}
	locked, err := exceptionsLockedImages(lockPath)
	if err != nil {
		return nil, err
	}
	listed := map[string]bool{}
	for _, s := range list.Signature {
		listed[s.Component] = true
		field := fmt.Sprintf("signature[%s]", s.Component)
		flag, inLock := lock[s.Component]
		switch {
		case !inLock:
			add(field, "component %s is not in the lock", s.Component)
		case !flag:
			add(field, "component %s is listed, but the lock does not set bootstrapException: true", s.Component)
		}
		// A pinned image is exactly an image the lock pins for the component:
		// its source and its digest, so the exception follows the lock.
		for _, ref := range s.PinnedImages {
			if inLock && !slices.Contains(locked[s.Component], ref) {
				add(field, "pinned image %s is not an image the lock pins for component %s (%s)", ref, s.Component, orNone(locked[s.Component]))
			}
		}
	}
	var flagged []string
	for name, flag := range lock {
		if flag && !listed[name] {
			flagged = append(flagged, name)
		}
	}
	sort.Strings(flagged)
	for _, name := range flagged {
		add("signature", "the lock sets bootstrapException: true for %s, but the list has no entry for it", name)
	}
	return findings, nil
}

// orNone lists the references, or says that there are none.
func orNone(refs []string) string {
	if len(refs) == 0 {
		return "the lock pins no image for it"
	}
	return "the lock pins " + strings.Join(refs, ", ")
}

// VulnerabilityCheck checks the vulnerability exceptions against their schema,
// the component lock and the date today.
func VulnerabilityCheck(path, lockPath string, today time.Time) ([]ExceptionsFinding, error) {
	data, missing, err := exceptionsRead(path)
	if err != nil {
		return nil, err
	}
	if missing != nil {
		return []ExceptionsFinding{*missing}, nil
	}
	findings := exceptionsSchema(path, "vulnerability-exceptions", data)
	var doc struct {
		Exceptions []struct {
			Vulnerability string   `json:"vulnerability"`
			Components    []string `json:"components"`
			Expires       string   `json:"expires"`
		} `json:"exceptions"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return append(findings, ExceptionsFinding{File: path, Reason: "not a vulnerability exception list: " + err.Error()}), nil
	}
	add := func(field, format string, args ...any) {
		findings = append(findings, ExceptionsFinding{File: path, Field: field, Reason: fmt.Sprintf(format, args...)})
	}
	day := time.Date(today.Year(), today.Month(), today.Day(), 0, 0, 0, 0, time.UTC)
	limit := day.AddDate(0, 0, exceptionsMaxDays)

	lock, lockMissing, err := exceptionsLock(lockPath)
	if err != nil {
		return nil, err
	}
	if lockMissing != nil {
		findings = append(findings, *lockMissing)
	}
	for _, e := range doc.Exceptions {
		field := fmt.Sprintf("exceptions[%s]", e.Vulnerability)
		if exp, err := time.Parse(time.DateOnly, e.Expires); err == nil {
			switch {
			case exp.Before(day):
				add(field, "expired on %s", e.Expires)
			case exp.After(limit):
				add(field, "expires on %s, more than 90 days after %s", e.Expires, day.Format(time.DateOnly))
			}
		} else if e.Expires != "" {
			add(field, "expiry %q is not a date", e.Expires)
		}
		if lock != nil {
			for _, c := range e.Components {
				if _, ok := lock[c]; !ok && !ProjectImages[c] {
					add(field, "component %s is not in the lock", c)
				}
			}
		}
	}
	return findings, nil
}

// ProjectImages are the images built from this repository. A vulnerability
// exception may name one before its release is pinned in the lock.
var ProjectImages = map[string]bool{"officina-bootloader": true, "officina-handshake": true, "officina-sweeper": true}

// exceptionsRotatable are the rotation methods that need a path and consumers.
var exceptionsRotatable = map[string]bool{"keycloak-grace": true, "dual-key": true, "regenerate-and-roll": true}

// ManagedSecretsCheck checks the managed-secrets inventory against its schema.
func ManagedSecretsCheck(path string) ([]ExceptionsFinding, error) {
	data, missing, err := exceptionsRead(path)
	if err != nil {
		return nil, err
	}
	if missing != nil {
		return []ExceptionsFinding{*missing}, nil
	}
	findings := exceptionsSchema(path, "managed-secrets", data)
	var doc struct {
		Secrets []struct {
			Name      string `json:"name"`
			Path      string `json:"path"`
			Location  string `json:"location"`
			Rotation  string `json:"rotation"`
			Reason    string `json:"reason"`
			Consumers []any  `json:"consumers"`
		} `json:"secrets"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return append(findings, ExceptionsFinding{File: path, Reason: "not a managed-secrets inventory: " + err.Error()}), nil
	}
	add := func(field, reason string) {
		findings = append(findings, ExceptionsFinding{File: path, Field: field, Reason: reason})
	}
	for _, s := range doc.Secrets {
		field := fmt.Sprintf("secrets[%s]", s.Name)
		if s.Rotation == "none" && s.Reason == "" {
			add(field, "rotation none needs a reason")
		}
		if exceptionsRotatable[s.Rotation] {
			if s.Path == "" {
				add(field, "rotation "+s.Rotation+" needs a secret store path")
			}
			if len(s.Consumers) == 0 {
				add(field, "rotation "+s.Rotation+" needs consumers")
			}
		}
		if s.Path == "" && s.Location == "" {
			add(field, "an entry without a secret store path needs a location")
		}
	}
	return findings, nil
}

// ExceptionsCheck runs every part of ci.exceptions.
func ExceptionsCheck(in ExceptionsInput) ([]ExceptionsFinding, error) {
	var all []ExceptionsFinding
	if _, missing, err := exceptionsRead(in.Lock); err != nil {
		return nil, err
	} else if missing != nil {
		all = append(all, *missing)
	}
	// With the lock missing, each part reports only its own file.
	lockPath := in.Lock
	b, err := BootstrapCheck(in.Bootstrap, lockPath)
	if err != nil {
		return nil, err
	}
	v, err := VulnerabilityCheck(in.Vulnerability, lockPath, in.Today)
	if err != nil {
		return nil, err
	}
	m, err := ManagedSecretsCheck(in.ManagedSecrets)
	if err != nil {
		return nil, err
	}
	for _, f := range append(append(b, v...), m...) {
		if f.File == in.Lock && f.Reason == "file is missing" {
			continue // already reported once
		}
		all = append(all, f)
	}
	return all, nil
}

func runExceptions(_ context.Context, env *checks.Env) (checks.Report, error) {
	root := env.RepoRoot
	in := ExceptionsInputFor(root, time.Now().UTC())
	findings, err := ExceptionsCheck(in)
	if err != nil {
		return checks.Report{}, err
	}
	if len(findings) == 0 {
		return checks.Report{Verdict: checks.Pass, Details: map[string]any{"findings": 0}}, nil
	}
	obs := make([]string, 0, len(findings))
	for _, f := range findings {
		if rel, err := filepath.Rel(root, f.File); err == nil && !strings.HasPrefix(rel, "..") {
			f.File = filepath.ToSlash(rel)
		}
		obs = append(obs, f.String())
	}
	return checks.Report{Verdict: checks.Fail, Details: map[string]any{"findings": len(findings)}, Observations: obs}, nil
}

func init() {
	checks.Register(checks.Check{Name: "ci.exceptions", Suite: checks.SuiteOffline, Run: runExceptions})
}
