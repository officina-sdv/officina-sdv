// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"k8s.io/client-go/kubernetes"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
)

// DeployerComponent is the component name of the deployer image.
const DeployerComponent = "officina-bootloader"

// Manifest is the ComponentManifest of a lab: what the lock pins, what runs,
// and every running image that does not match the lock.
type Manifest struct {
	Components []Component `json:"components"`
	Running    []Running   `json:"running"`
	Deviations []Deviation `json:"deviations"`
}

// Component is one pinned component as installed.
type Component struct {
	Name               string `json:"name"`
	Kind               string `json:"kind"`
	Version            string `json:"version"`
	Digest             string `json:"digest,omitempty"`
	Mirror             string `json:"mirror,omitempty"`
	Signed             bool   `json:"signed,omitempty"`
	BootstrapException bool   `json:"bootstrapException,omitempty"`
	Licence            string `json:"licence,omitempty"`
}

// Running is one running container.
type Running struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	Container string `json:"container"`
	Image     string `json:"image"`
	ImageID   string `json:"imageID"`
	// Digest is the digest the image ID ends with; not part of the
	// manifest's JSON, whose shape the evidence record fixes.
	Digest string `json:"-"`
}

// Signatures tells whether a lab registry reference carries a platform
// signature.
type Signatures interface {
	Signed(ctx context.Context, ref string) (bool, error)
}

// Input is what Build reads.
type Input struct {
	Lock    *lock.Lock
	DNSZone string
	// Identity is the verified deployer identity; the deployer's entry
	// carries its image digest.
	Identity buildinfo.Identity
	// DeployerVersion is the deployer's version (its Git revision).
	DeployerVersion string
	Signatures      Signatures
	Kube            kubernetes.Interface
	// Exceptions is the bootstrap exception list: an image it allows
	// unsigned in a namespace, the one admission lets run there, is no
	// unsigned deviation in that namespace.
	Exceptions *lock.BootstrapExceptions
}

// Build builds the manifest: the components of the lock and the deployer,
// the running containers of every namespace, and the deviations.
func Build(ctx context.Context, in Input) (*Manifest, error) {
	if in.Identity.IsZero() {
		return nil, errors.New("component manifest: the deployer identity is not verified")
	}
	if in.Lock == nil || in.Kube == nil || in.Signatures == nil {
		return nil, errors.New("component manifest: lock, cluster and signature lookup are required")
	}
	m := &Manifest{Components: []Component{}, Running: []Running{}, Deviations: []Deviation{}}
	var pinnedDeployer *lock.Component
	for _, c := range in.Lock.Components {
		if c.Name == DeployerComponent {
			pinned := c
			pinnedDeployer = &pinned
			continue
		}
		comp, err := component(ctx, in, c)
		if err != nil {
			return nil, err
		}
		m.Components = append(m.Components, comp)
	}
	m.Components = append(m.Components, Component{
		Name: DeployerComponent, Kind: lock.KindImage, Version: in.DeployerVersion,
		Digest: in.Identity.Digest(), Licence: "Apache-2.0",
	})
	if pinnedDeployer != nil && pinnedDeployer.Digest != "" && pinnedDeployer.Digest != in.Identity.Digest() {
		m.Deviations = append(m.Deviations, Deviation{Image: in.Identity.Image(), Reason: ReasonDigestMismatch})
	}
	sort.SliceStable(m.Components, func(i, j int) bool { return m.Components[i].Name < m.Components[j].Name })

	running, err := ListRunning(ctx, in.Kube)
	if err != nil {
		return nil, err
	}
	m.Running = running
	devs, err := deviations(ctx, in, running)
	if err != nil {
		return nil, err
	}
	m.Deviations = append(m.Deviations, devs...)
	return m, nil
}

func component(ctx context.Context, in Input, c lock.Component) (Component, error) {
	out := Component{Name: c.Name, Kind: c.Kind, Version: c.Version, Digest: c.Digest,
		BootstrapException: c.BootstrapException, Licence: c.Licence}
	if c.Kind != lock.KindImage || c.Digest == "" || c.BootstrapException {
		return out, nil
	}
	ref, err := c.MirrorRef(in.DNSZone)
	if err != nil {
		return Component{}, err
	}
	out.Mirror = ref
	signed, err := in.Signatures.Signed(ctx, ref)
	if err != nil {
		return Component{}, fmt.Errorf("signature of %s: %w", c.Name, err)
	}
	out.Signed = signed
	return out, nil
}
