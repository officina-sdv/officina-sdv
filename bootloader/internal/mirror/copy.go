// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
)

// ExitArtefact is the exit status of a mirroring, scan-gate or signing
// failure.
const ExitArtefact = 8

// SigningKeyURI names the platform signing key in the secret store.
const SigningKeyURI = "openbao://officina-platform-signing"

// robotTTL is the lifetime of the per-run robot account that pushes.
const robotTTL = 24 * time.Hour

// Robot is a Harbor robot account.
type Robot struct {
	Name      string
	Secret    string
	ExpiresAt time.Time
}

// Harbor is the part of Harbor's API that mirroring uses.
type Harbor interface {
	CreateRobot(ctx context.Context, project string, ttl time.Duration) (Robot, error)
	Scan(ctx context.Context, repository, digest string) error
	ScanReport(ctx context.Context, repository, digest string) (ScanReport, error)
}

// SignOptions configure a signature.
type SignOptions struct {
	// Key is the signing key URI.
	Key string
	// Recursive signs every manifest of an index as well.
	Recursive bool
}

// Signer signs mirror references with the platform key.
type Signer interface {
	Sign(ctx context.Context, ref string, o SignOptions) error
	Signed(ctx context.Context, ref string) (bool, error)
}

// Options configure the promotion of locked images into the lab mirror.
type Options struct {
	Lock       *lock.Lock
	Exceptions *lock.VulnerabilityExceptions
	// MirrorHost is the registry host of the lab mirror (harbor.<zone>).
	MirrorHost string
	Harbor     Harbor
	Signer     Signer
	Now        func() time.Time
	// Insecure allows plain HTTP registries (tests only).
	Insecure bool
	// PollInterval is the wait between scan report reads.
	PollInterval time.Duration
	// ScanTimeout bounds the wait for a scan.
	ScanTimeout time.Duration
	// Resign signs again even when a signature exists (after the gate).
	Resign bool
	// Robot is the run's push account; when nil, one is created on the
	// first copy and kept for the run.
	Robot *Robot
	// Transport reaches the registries (system roots and the lab CA); nil
	// uses the default transport.
	Transport http.RoundTripper
	// Conformance also promotes the images of the stage conformance (a lab
	// with conformance.enabled).
	Conformance bool
}

func (o Options) remoteOpts(ctx context.Context, extra ...remote.Option) []remote.Option {
	opts := append([]remote.Option{remote.WithContext(ctx)}, extra...)
	if o.Transport != nil {
		opts = append(opts, remote.WithTransport(o.Transport))
	}
	return opts
}

// Result is the outcome of one promotion.
type Result struct {
	Component string
	MirrorRef string
	// Copied reports that the image was copied by this promotion.
	Copied bool
	// Signed reports that this promotion signed the image.
	Signed bool
}

// Error is a mirroring, scan-gate or signing failure (exit 8); it names the
// artefact.
type Error struct {
	Component string
	Ref       string
	Reason    string
}

func (e *Error) Error() string {
	return fmt.Sprintf("artefact %s (%s): %s", e.Component, e.Ref, e.Reason)
}

// ExitCode implements the exit status.
func (e *Error) ExitCode() int { return ExitArtefact }

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o Options) nameOpts() []name.Option {
	if o.Insecure {
		return []name.Option{name.Insecure}
	}
	return nil
}

// NewRobot creates the run's push account on the mirror project; it expires
// after one day.
func NewRobot(ctx context.Context, h Harbor) (Robot, error) {
	return h.CreateRobot(ctx, lock.MirrorProject, robotTTL)
}

// MirrorRepository returns the repository of a component in the mirror.
func MirrorRepository(mirrorHost string, c lock.Component) (string, error) {
	p, err := lock.MirrorPath(c.Source)
	if err != nil {
		return "", err
	}
	return mirrorHost + "/" + lock.MirrorProject + "/" + p, nil
}

// copyImage copies the full index or image of the locked digest from its
// source into the mirror and checks the digest on both sides. There is never
// a fallback to a tag.
func copyImage(ctx context.Context, o *Options, c lock.Component, dstRepo string) error {
	fail := func(format string, args ...any) error {
		return &Error{Component: c.Name, Ref: c.Source + "@" + c.Digest, Reason: fmt.Sprintf(format, args...)}
	}
	src, err := name.NewDigest(c.Source+"@"+c.Digest, o.nameOpts()...)
	if err != nil {
		return fail("source reference: %v", err)
	}
	desc, err := remote.Get(src, o.remoteOpts(ctx)...)
	if err != nil {
		return fail("the source does not hold the locked digest: %v", err)
	}
	if desc.Digest.String() != c.Digest {
		return fail("the source returned digest %s", desc.Digest)
	}
	if o.Robot == nil {
		r, err := NewRobot(ctx, o.Harbor)
		if err != nil {
			return fail("robot account: %v", err)
		}
		o.Robot = &r
	}
	auth := remote.WithAuth(&authn.Basic{Username: o.Robot.Name, Password: o.Robot.Secret})
	dst, err := name.NewDigest(dstRepo+"@"+c.Digest, o.nameOpts()...)
	if err != nil {
		return fail("mirror reference: %v", err)
	}
	if desc.MediaType.IsIndex() {
		idx, err := desc.ImageIndex()
		if err != nil {
			return fail("read the index: %v", err)
		}
		err = remote.WriteIndex(dst, idx, o.remoteOpts(ctx, auth)...)
		if err != nil {
			return fail("copy the index: %v", err)
		}
	} else {
		img, err := desc.Image()
		if err != nil {
			return fail("read the image: %v", err)
		}
		if err := remote.Write(dst, img, o.remoteOpts(ctx, auth)...); err != nil {
			return fail("copy the image: %v", err)
		}
	}
	got, err := mirrorDigest(ctx, o, dstRepo, c.Digest)
	if err != nil || got != c.Digest {
		return fail("the mirror holds digest %q after the copy: %v", got, err)
	}
	return nil
}

// mirrorDigest returns the digest the mirror serves for a digest reference,
// or "" when it does not hold it.
func mirrorDigest(ctx context.Context, o *Options, repo, digest string) (string, error) {
	ref, err := name.NewDigest(repo+"@"+digest, o.nameOpts()...)
	if err != nil {
		return "", err
	}
	desc, err := remote.Head(ref, o.remoteOpts(ctx)...)
	if err != nil {
		var te interface{ Temporary() bool }
		if errors.As(err, &te) && te.Temporary() {
			return "", err
		}
		if strings.Contains(err.Error(), "MANIFEST_UNKNOWN") || strings.Contains(err.Error(), "404") || strings.Contains(err.Error(), "NOT_FOUND") {
			return "", nil
		}
		return "", err
	}
	return desc.Digest.String(), nil
}

// Promote copies a locked image into the mirror unless it is there, runs the
// promotion gate on its latest scan report (always, also for an image already
// mirrored and signed), and signs it unless a signature exists (or Resign is
// set). It stops with exit 8 naming the artefact on any failure.
func Promote(ctx context.Context, o Options, c lock.Component) (Result, error) {
	return promote(ctx, &o, c)
}

func promote(ctx context.Context, o *Options, c lock.Component) (Result, error) {
	res := Result{Component: c.Name}
	if c.Kind != lock.KindImage || c.Digest == "" {
		return res, &Error{Component: c.Name, Ref: c.Source, Reason: "not an image pinned by digest"}
	}
	repo, err := MirrorRepository(o.MirrorHost, c)
	if err != nil {
		return res, &Error{Component: c.Name, Ref: c.Source, Reason: err.Error()}
	}
	res.MirrorRef = repo + "@" + c.Digest
	have, err := mirrorDigest(ctx, o, repo, c.Digest)
	if err != nil {
		return res, &Error{Component: c.Name, Ref: res.MirrorRef, Reason: fmt.Sprintf("read the mirror: %v", err)}
	}
	if have != c.Digest {
		if err := copyImage(ctx, o, c, repo); err != nil {
			return res, err
		}
		res.Copied = true
	}
	path := strings.TrimPrefix(repo, o.MirrorHost+"/"+lock.MirrorProject+"/")
	if err := gate(ctx, o, c, path, res.MirrorRef, res.Copied); err != nil {
		return res, err
	}
	signed, err := o.Signer.Signed(ctx, res.MirrorRef)
	if err != nil {
		return res, &Error{Component: c.Name, Ref: res.MirrorRef, Reason: fmt.Sprintf("signature check: %v", err)}
	}
	if !signed || o.Resign {
		if err := o.Signer.Sign(ctx, res.MirrorRef, SignOptions{Key: SigningKeyURI, Recursive: true}); err != nil {
			return res, &Error{Component: c.Name, Ref: res.MirrorRef, Reason: fmt.Sprintf("sign: %v", err)}
		}
		res.Signed = true
	}
	return res, nil
}

// PromoteAll promotes every locked image that runs in the lab (every image
// except build-only deployer images, and the conformance
// images unless o.Conformance is set), in lock order, with one robot account
// for the run. It stops at the first failure, before any later image is
// used.
func PromoteAll(ctx context.Context, o Options) ([]Result, error) {
	var out []Result
	for _, c := range o.Lock.Images() {
		if (c.Stage == lock.StageDeployer && c.Name != lock.LocalPathHelperComponent) ||
			(c.Stage == lock.StageConformance && !o.Conformance) {
			continue
		}
		r, err := promote(ctx, &o, c)
		out = append(out, r)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}
