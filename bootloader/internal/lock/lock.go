// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lock

import (
	"fmt"
	"os"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/schemas"
)

// Component kinds.
const (
	KindImage     = "image"
	KindChart     = "chart"
	KindToolchain = "toolchain"
	KindBinary    = "binary"
	KindOSPackage = "os-package"
)

// Stages with a special meaning for the mirror.
const (
	// StageDeployer entries are build inputs, excluded from mirroring unless
	// also consumed as runtime helpers.
	StageDeployer = "deployer"
	// StageConformance entries are used only by the conformance scenarios
	// and are mirrored only on labs with conformance.enabled.
	StageConformance = "conformance"
)

// LocalPathHelperComponent is both a deployer base and a runtime helper.
// Keep its promotion identity shared with the stage-2 image reference.
const LocalPathHelperComponent = "debian-13-slim"

// MirrorProject is the registry project that holds the lab's mirrored images.
const MirrorProject = "officina-mirror"

// Lock is the component lock (charts/officina-sdv/components.lock.yaml).
type Lock struct {
	APIVersion string      `json:"apiVersion"`
	Kind       string      `json:"kind"`
	Components []Component `json:"components"`
}

// Component is one pinned component.
type Component struct {
	Name                 string                `json:"name"`
	Kind                 string                `json:"kind"`
	Version              string                `json:"version"`
	Source               string                `json:"source"`
	Digest               string                `json:"digest,omitempty"`
	Chart                *Chart                `json:"chart,omitempty"`
	Licence              string                `json:"licence"`
	Stage                string                `json:"stage"`
	BootstrapException   bool                  `json:"bootstrapException,omitempty"`
	BuiltFrom            string                `json:"builtFrom,omitempty"`
	BaseImage            string                `json:"baseImage,omitempty"`
	DistributionSnapshot *DistributionSnapshot `json:"distributionSnapshot,omitempty"`
	SBOM                 *FileRef              `json:"sbom,omitempty"`
	Notes                string                `json:"notes,omitempty"`
}

// Chart lists the image components a chart renders.
type Chart struct {
	Name   string   `json:"name,omitempty"`
	Images []string `json:"images,omitempty"`
}

// DistributionSnapshot is the pinned snapshot a project image installs
// distribution packages from (the Debian main archive, and optionally the
// security archive of the same date), and the committed list of those
// packages.
type DistributionSnapshot struct {
	URL         string  `json:"url"`
	SecurityURL string  `json:"securityUrl,omitempty"`
	PackageList FileRef `json:"packageList"`
}

// FileRef is a committed file and its SHA-256.
type FileRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Load reads and validates a lock file.
func Load(path string) (*Lock, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the path is the lock file named by the caller
	if err != nil {
		return nil, err
	}
	l, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return l, nil
}

// Parse validates a lock document against its schema and decodes it.
// Component names must be unique.
func Parse(data []byte) (*Lock, error) {
	if err := schemas.ValidateYAML("components-lock", data); err != nil {
		return nil, err
	}
	var l Lock
	if err := yaml.UnmarshalStrict(data, &l); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, c := range l.Components {
		if seen[c.Name] {
			return nil, fmt.Errorf("component %s is listed twice", c.Name)
		}
		seen[c.Name] = true
	}
	return &l, nil
}

// Component returns the component with the given name.
func (l *Lock) Component(name string) (Component, bool) {
	for _, c := range l.Components {
		if c.Name == name {
			return c, true
		}
	}
	return Component{}, false
}

// Images returns the image components in lock order.
func (l *Lock) Images() []Component {
	var out []Component
	for _, c := range l.Components {
		if c.Kind == KindImage {
			out = append(out, c)
		}
	}
	return out
}

// MirrorRefs returns the lab mirror reference of every image component, by
// component name.
func (l *Lock) MirrorRefs(dnsZone string) (map[string]string, error) {
	out := map[string]string{}
	for _, c := range l.Images() {
		ref, err := c.MirrorRef(dnsZone)
		if err != nil {
			return nil, err
		}
		out[c.Name] = ref
	}
	return out, nil
}

// MirrorRef returns the image's reference in the lab registry:
// harbor.<dnsZone>/officina-mirror/<MirrorPath(source)>@<digest>. The digest
// is always the locked one; an image without a digest has no mirror reference.
func (c Component) MirrorRef(dnsZone string) (string, error) {
	if c.Kind != KindImage {
		return "", fmt.Errorf("component %s is a %s, not an image", c.Name, c.Kind)
	}
	if dnsZone == "" {
		return "", fmt.Errorf("component %s: empty DNS zone", c.Name)
	}
	if c.Digest == "" {
		return "", fmt.Errorf("component %s has no digest", c.Name)
	}
	p, err := MirrorPath(c.Source)
	if err != nil {
		return "", fmt.Errorf("component %s: %w", c.Name, err)
	}
	return fmt.Sprintf("harbor.%s/%s/%s@%s", dnsZone, MirrorProject, p, c.Digest), nil
}

// MirrorPath returns the repository path an upstream image keeps in the
// mirror project: the source without its registry host and without an
// "oci://" scheme. The first path element is a registry host when it contains
// a dot or a colon or is "localhost" (quay.io/ceph/ceph → ceph/ceph,
// docker.io/library/busybox → library/busybox). Otherwise the source is a
// Docker Hub repository and is kept as it is (openbao/openbao →
// openbao/openbao), with "library/" added to a single Docker Hub name
// (busybox or docker.io/busybox → library/busybox; localhost/app → app). A source with a tag, a digest or another URL scheme is
// refused: the digest comes from the lock only.
func MirrorPath(source string) (string, error) {
	s := strings.TrimPrefix(source, "oci://")
	if s == "" {
		return "", fmt.Errorf("empty image source")
	}
	if strings.Contains(s, "://") {
		return "", fmt.Errorf("image source %q is not a registry repository", source)
	}
	if strings.Contains(s, "@") {
		return "", fmt.Errorf("image source %q carries a digest", source)
	}
	parts := strings.Split(s, "/")
	if strings.Contains(parts[len(parts)-1], ":") {
		return "", fmt.Errorf("image source %q carries a tag", source)
	}
	dockerHub := true
	if len(parts) > 1 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		dockerHub = parts[0] == "docker.io"
		parts = parts[1:]
	}
	for _, p := range parts {
		if p == "" {
			return "", fmt.Errorf("image source %q has an empty path element", source)
		}
	}
	if dockerHub && len(parts) == 1 {
		parts = []string{"library", parts[0]}
	}
	return strings.Join(parts, "/"), nil
}
