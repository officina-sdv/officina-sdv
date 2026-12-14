// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/schemas"
)

// Repository paths the checks compare the lab with.
const (
	BootstrapExceptionsPath     = "charts/officina-sdv/bootstrap-exceptions.yaml"
	VulnerabilityExceptionsPath = "charts/officina-sdv/vulnerability-exceptions.yaml"
	ComponentsLockPath          = "charts/officina-sdv/components.lock.yaml"
)

// BootstrapExceptions is the signature and Pod Security exception list.
type BootstrapExceptions struct {
	Signature []struct {
		Component string `json:"component"`
		Namespace string `json:"namespace"`
		// Images are repositories; PinnedImages are "repository@digest".
		Images       []string `json:"images"`
		PinnedImages []string `json:"pinnedImages"`
	} `json:"signature"`
	PodSecurity []PodSecurityException `json:"podSecurity"`
}

// PodSecurityException is a namespace whose enforce level is not restricted.
type PodSecurityException struct {
	Namespace  string `json:"namespace"`
	Level      string `json:"level"`
	Reason     string `json:"reason"`
	Components []struct {
		Name string `json:"name"`
		Pods struct {
			OwnerKind string   `json:"ownerKind"`
			Names     []string `json:"names"`
			Match     string   `json:"match"`
		} `json:"pods"`
		Placement struct {
			Nodes     string `json:"nodes"`
			NodePool  string `json:"nodePool"`
			Successor string `json:"successor"`
		} `json:"placement"`
	} `json:"components"`
}

// AllowsUnsigned reports whether an unsigned image of the repository at the
// digest may run in the namespace: its repository is listed there, or the
// image is pinned there at exactly this digest.
func (b *BootstrapExceptions) AllowsUnsigned(namespace, repository, digest string) bool {
	for _, s := range b.Signature {
		if s.Namespace != namespace {
			continue
		}
		if slices.Contains(s.Images, repository) {
			return true
		}
		if digest != "" && slices.Contains(s.PinnedImages, repository+"@"+digest) {
			return true
		}
	}
	return false
}

// PodSecurityFor returns the exception of a namespace, or nil.
func (b *BootstrapExceptions) PodSecurityFor(namespace string) *PodSecurityException {
	for i := range b.PodSecurity {
		if b.PodSecurity[i].Namespace == namespace {
			return &b.PodSecurity[i]
		}
	}
	return nil
}

func readValidated(root, rel, schema string, out any) error {
	data, err := os.ReadFile(filepath.Join(root, rel)) //nolint:gosec // inside the checkout
	if err != nil {
		return err
	}
	if schema != "" {
		if err := schemas.ValidateYAML(schema, data); err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
	}
	if err := yaml.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s: %w", rel, err)
	}
	return nil
}

// LoadBootstrapExceptions reads and validates bootstrap-exceptions.yaml.
func LoadBootstrapExceptions(root string) (*BootstrapExceptions, error) {
	var b BootstrapExceptions
	if err := readValidated(root, BootstrapExceptionsPath, "bootstrap-exceptions", &b); err != nil {
		return nil, err
	}
	return &b, nil
}

// VulnerabilityExceptions lists accepted critical findings per component.
type VulnerabilityExceptions struct {
	Exceptions []struct {
		Vulnerability string   `json:"vulnerability"`
		Components    []string `json:"components"`
		Expires       string   `json:"expires"`
	} `json:"exceptions"`
}

// LoadVulnerabilityExceptions reads and validates vulnerability-exceptions.yaml.
func LoadVulnerabilityExceptions(root string) (*VulnerabilityExceptions, error) {
	var v VulnerabilityExceptions
	if err := readValidated(root, VulnerabilityExceptionsPath, "vulnerability-exceptions", &v); err != nil {
		return nil, err
	}
	for _, e := range v.Exceptions {
		if _, err := time.Parse(time.DateOnly, e.Expires); err != nil {
			return nil, fmt.Errorf("exception %s: expiry %q: %w", e.Vulnerability, e.Expires, err)
		}
	}
	return &v, nil
}

func expired(expires string, today time.Time) bool {
	t, err := time.Parse(time.DateOnly, expires)
	if err != nil {
		return true
	}
	y, m, d := today.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC).After(t)
}

// Expired returns the vulnerabilities whose exception has expired on today.
func (v *VulnerabilityExceptions) Expired(today time.Time) []string {
	var out []string
	for _, e := range v.Exceptions {
		if expired(e.Expires, today) {
			out = append(out, e.Vulnerability)
		}
	}
	return out
}

// Covers reports whether an unexpired exception accepts the finding for the
// component on today.
func (v *VulnerabilityExceptions) Covers(vulnerability, component string, today time.Time) bool {
	for _, e := range v.Exceptions {
		if e.Vulnerability != vulnerability || expired(e.Expires, today) {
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

// LockEntry is one component of components.lock.yaml.
type LockEntry struct {
	Name               string    `json:"name"`
	Kind               string    `json:"kind"`
	Version            string    `json:"version"`
	Source             string    `json:"source"`
	Digest             string    `json:"digest"`
	BootstrapException bool      `json:"bootstrapException"`
	Stage              string    `json:"stage"`
	Chart              LockChart `json:"chart"`
}

// LockChart is the chart part of a locked chart.
type LockChart struct {
	Name string `json:"name"`
}

// Lock is the component lock.
type Lock struct {
	Components []LockEntry `json:"components"`
}

// LoadLock reads components.lock.yaml.
func LoadLock(root string) (*Lock, error) {
	var l Lock
	if err := readValidated(root, ComponentsLockPath, "", &l); err != nil {
		return nil, err
	}
	return &l, nil
}

// ImageByDigest returns the locked image with the digest, or nil.
func (l *Lock) ImageByDigest(digest string) *LockEntry {
	for i := range l.Components {
		if l.Components[i].Kind == "image" && l.Components[i].Digest == digest {
			return &l.Components[i]
		}
	}
	return nil
}
