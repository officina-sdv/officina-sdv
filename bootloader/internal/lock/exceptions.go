// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lock

import (
	"fmt"
	"os"
	"slices"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/schemas"
)

// BootstrapExceptions is the signature and Pod Security exception list
// (charts/officina-sdv/bootstrap-exceptions.yaml).
type BootstrapExceptions struct {
	APIVersion  string                 `json:"apiVersion"`
	Kind        string                 `json:"kind"`
	Signature   []SignatureException   `json:"signature"`
	PodSecurity []PodSecurityException `json:"podSecurity"`
}

// SignatureException allows unsigned images of one component in one
// namespace: by repository (Images), or one image at one digest
// (PinnedImages, each "repository@digest").
type SignatureException struct {
	Component    string   `json:"component"`
	Namespace    string   `json:"namespace"`
	Images       []string `json:"images,omitempty"`
	PinnedImages []string `json:"pinnedImages,omitempty"`
	Reason       string   `json:"reason"`
}

// PodSecurityException is a namespace whose enforce level is not restricted.
type PodSecurityException struct {
	Namespace  string            `json:"namespace"`
	Level      string            `json:"level"`
	Reason     string            `json:"reason"`
	Components []ExemptComponent `json:"components"`
}

// ExemptComponent is a component whose pods are exempt from restricted.
type ExemptComponent struct {
	Name      string    `json:"name"`
	Pods      PodMatch  `json:"pods"`
	Reason    string    `json:"reason"`
	Placement Placement `json:"placement"`
}

// PodMatch recognises a component's pods.
type PodMatch struct {
	OwnerKind string   `json:"ownerKind"`
	Names     []string `json:"names"`
	Match     string   `json:"match,omitempty"`
}

// Placement is the node placement of an exempt component.
type Placement struct {
	Nodes     string `json:"nodes"`
	NodePool  string `json:"nodePool,omitempty"`
	Successor string `json:"successor,omitempty"`
}

// LoadBootstrapExceptions reads and validates a bootstrap exception list.
func LoadBootstrapExceptions(path string) (*BootstrapExceptions, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the path is named by the caller
	if err != nil {
		return nil, err
	}
	b, err := ParseBootstrapExceptions(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}

// ParseBootstrapExceptions validates a bootstrap exception list against its
// schema and decodes it.
func ParseBootstrapExceptions(data []byte) (*BootstrapExceptions, error) {
	if err := schemas.ValidateYAML("bootstrap-exceptions", data); err != nil {
		return nil, err
	}
	var b BootstrapExceptions
	if err := yaml.UnmarshalStrict(data, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

// SignatureComponents returns the names of the components with a signature
// exception.
func (b *BootstrapExceptions) SignatureComponents() map[string]bool {
	out := map[string]bool{}
	for _, s := range b.Signature {
		out[s.Component] = true
	}
	return out
}

// AllowsUnsigned reports whether an unsigned image of the repository at the
// digest may run in the namespace: its repository is listed there, or the
// image is pinned there at exactly this digest. A nil list allows nothing.
func (b *BootstrapExceptions) AllowsUnsigned(namespace, repository, digest string) bool {
	if b == nil {
		return false
	}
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
