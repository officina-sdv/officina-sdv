// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lock

import (
	"fmt"
	"os"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/schemas"
)

// VulnerabilityExceptions lists accepted critical findings
// (charts/officina-sdv/vulnerability-exceptions.yaml).
type VulnerabilityExceptions struct {
	APIVersion string                   `json:"apiVersion"`
	Kind       string                   `json:"kind"`
	Exceptions []VulnerabilityException `json:"exceptions"`
}

// VulnerabilityException accepts one finding for some components until it
// expires.
type VulnerabilityException struct {
	Vulnerability string   `json:"vulnerability"`
	Components    []string `json:"components"`
	Reason        string   `json:"reason"`
	Expires       string   `json:"expires"`
	Approver      string   `json:"approver"`

	expires time.Time
}

// LoadVulnerabilityExceptions reads and validates a vulnerability exception list.
func LoadVulnerabilityExceptions(path string) (*VulnerabilityExceptions, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the path is named by the caller
	if err != nil {
		return nil, err
	}
	v, err := ParseVulnerabilityExceptions(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

// ParseVulnerabilityExceptions validates a vulnerability exception list
// against its schema and decodes it.
func ParseVulnerabilityExceptions(data []byte) (*VulnerabilityExceptions, error) {
	if err := schemas.ValidateYAML("vulnerability-exceptions", data); err != nil {
		return nil, err
	}
	var v VulnerabilityExceptions
	if err := yaml.UnmarshalStrict(data, &v); err != nil {
		return nil, err
	}
	for i := range v.Exceptions {
		e := &v.Exceptions[i]
		t, err := time.Parse(time.DateOnly, e.Expires)
		if err != nil {
			return nil, fmt.Errorf("exception %s: expiry %q: %w", e.Vulnerability, e.Expires, err)
		}
		e.expires = t
	}
	return &v, nil
}

// expired reports whether the exception no longer applies on today. An
// exception applies up to and including its expiry date.
func (e VulnerabilityException) expired(today time.Time) bool {
	y, m, d := today.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC).After(e.expires)
}

// Expired returns the exceptions that have expired on today.
func (v *VulnerabilityExceptions) Expired(today time.Time) []VulnerabilityException {
	var out []VulnerabilityException
	for _, e := range v.Exceptions {
		if e.expired(today) {
			out = append(out, e)
		}
	}
	return out
}

// Covers reports whether an unexpired exception accepts the finding for the
// component on today.
func (v *VulnerabilityExceptions) Covers(vulnerability, component string, today time.Time) bool {
	for _, e := range v.Exceptions {
		if e.Vulnerability != vulnerability || e.expired(today) {
			continue
		}
		for _, c := range e.Components {
			if c == component {
				return true
			}
		}
	}
	return false
}
