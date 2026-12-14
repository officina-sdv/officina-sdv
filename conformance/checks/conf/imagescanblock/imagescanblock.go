// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package imagescanblock is the conformance scenario conf.image-scan-block:
// the integration project refuses to serve a known-vulnerable image; apply
// stops with exit 8 before promoting an image with an unexcepted critical
// finding; and an already promoted, running digest that gains such a
// finding is refused again by the next apply while its pod keeps running,
// until an unexpired exception lists it.
package imagescanblock

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.image-scan-block"

// Check is the registration of conf.image-scan-block.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// Options naming the test branches and inputs the maintainer prepares.
const (
	OptionBlockRevision     = "image-scan-block-revision"       // lock with an image with an unexcepted critical finding
	OptionBlockFinding      = "image-scan-block-finding"        // that finding's ID
	OptionRepromoteRevision = "image-scan-repromotion-revision" // the test component without its exception
	OptionRepromoteDigest   = "image-scan-repromotion-digest"   // the running digest
	OptionRepromoteFinding  = "image-scan-repromotion-finding"  // its finding's ID
	OptionRepromotePod      = "image-scan-repromotion-pod"      // <namespace>/<name> of its pod
	OptionRepromoteExcepted = "image-scan-repromotion-excepted" // the same lock with an unexpired exception
)

// Inputs are the scenario's inputs.
type Inputs struct {
	BlockRevision, BlockFinding                                                           string
	RepromoteRevision, RepromoteDigest, RepromoteFinding, RepromotePod, RepromoteExcepted string
}

// ReadInputs reads the inputs from the run's options.
func ReadInputs(env *checks.Env) (Inputs, error) {
	var in Inputs
	for opt, dst := range map[string]*string{
		OptionBlockRevision: &in.BlockRevision, OptionBlockFinding: &in.BlockFinding,
		OptionRepromoteRevision: &in.RepromoteRevision, OptionRepromoteDigest: &in.RepromoteDigest,
		OptionRepromoteFinding: &in.RepromoteFinding, OptionRepromotePod: &in.RepromotePod, OptionRepromoteExcepted: &in.RepromoteExcepted,
	} {
		if *dst = env.Option(opt); *dst == "" {
			return Inputs{}, confkit.MissingOption(opt)
		}
	}
	return in, nil
}

// Source drives the lab.
type Source interface {
	// PushFixture pushes the known-vulnerable fixture to officina-integration.
	PushFixture(ctx context.Context) (string, error)
	// Pull pulls a reference; an error means the registry refused it.
	Pull(ctx context.Context, ref string) error
	Apply(ctx context.Context, revision string) (labkit.DeployerResult, error)
	NewestRecord(ctx context.Context, since time.Time) (*confkit.RecordInfo, error)
	PodRunning(ctx context.Context, pod string) (bool, error)
	Now() time.Time
}

var newSource = func(env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	cred, err := labkit.ReadTextFile(env, labkit.OptionHarborCredentials)
	if err != nil {
		return nil, err
	}
	user, pass, _ := strings.Cut(cred, ":")
	lock, err := labkit.LoadLock(env.RepoRoot)
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab, Lock: lock, Auth: &authn.Basic{Username: user, Password: pass}}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	in, err := ReadInputs(env)
	if err != nil {
		return checks.Report{}, err
	}
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src, in)
}

func names(r labkit.DeployerResult, words ...string) bool {
	out := append(append([]byte{}, r.Stdout...), r.Stderr...)
	for _, w := range words {
		if !bytes.Contains(out, []byte(w)) {
			return false
		}
	}
	return true
}

// Evaluate runs the pull guard, the promotion gate and the re-promotion gate.
func Evaluate(ctx context.Context, src Source, in Inputs) (checks.Report, error) {
	var p labkit.Problems
	details := map[string]any{}

	ref, err := src.PushFixture(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	pullRefused := src.Pull(ctx, ref) != nil
	details["pullRefused"] = pullRefused
	if !pullRefused {
		p.Addf("officina-integration served the known-vulnerable fixture %s", ref)
	}

	start := src.Now()
	res, err := src.Apply(ctx, in.BlockRevision)
	if err != nil {
		return checks.Report{}, err
	}
	rec, err := src.NewestRecord(ctx, start)
	if err != nil {
		return checks.Report{}, err
	}
	details["promotionExit"] = res.ExitCode
	if res.ExitCode != confkit.ExitArtefact || !names(res, in.BlockFinding) {
		p.Addf("apply with an unexcepted critical finding exited %d, want 8 naming %s", res.ExitCode, in.BlockFinding)
	}
	if !rec.Aborted(3, confkit.ExitArtefact, in.BlockFinding) {
		p.Addf("no aborted evidence record with stage 3, exit 8 and a reason naming %s", in.BlockFinding)
	}

	res, err = src.Apply(ctx, in.RepromoteRevision)
	if err != nil {
		return checks.Report{}, err
	}
	details["repromotionExit"] = res.ExitCode
	if res.ExitCode != confkit.ExitArtefact || !names(res, in.RepromoteDigest, in.RepromoteFinding) {
		p.Addf("apply of a promoted digest with a new finding exited %d, want 8 naming %s and %s", res.ExitCode, in.RepromoteDigest, in.RepromoteFinding)
	}
	running, err := src.PodRunning(ctx, in.RepromotePod)
	if err != nil {
		return checks.Report{}, err
	}
	details["podKeptRunning"] = running
	if !running {
		p.Addf("pod %s stopped after the refused apply", in.RepromotePod)
	}
	res, err = src.Apply(ctx, in.RepromoteExcepted)
	if err != nil {
		return checks.Report{}, err
	}
	details["exceptedExit"] = res.ExitCode
	if res.ExitCode != confkit.ExitOK {
		p.Addf("apply with an unexpired exception exited %d, want 0", res.ExitCode)
	}
	return p.Report(details), nil
}

// LabSource drives a lab.
type LabSource struct {
	Lab  *confkit.Lab
	Lock *labkit.Lock
	Auth authn.Authenticator
	// last is the result of the latest apply, whose evidence-record lines
	// name its record.
	last labkit.DeployerResult
}

// PushFixture copies the locked fixture by digest to officina-integration.
func (s *LabSource) PushFixture(ctx context.Context) (string, error) {
	var fixture *labkit.LockEntry
	for i := range s.Lock.Components {
		if s.Lock.Components[i].Name == "image-scan-fixture" {
			fixture = &s.Lock.Components[i]
		}
	}
	if fixture == nil || fixture.Digest == "" {
		return "", errors.New("the lock has no image-scan-fixture digest")
	}
	src, err := name.NewDigest(fixture.Source + "@" + fixture.Digest)
	if err != nil {
		return "", err
	}
	img, err := remote.Image(src, remote.WithContext(ctx))
	if err != nil {
		return "", fmt.Errorf("fixture %s: %w", src, err)
	}
	dst, err := name.NewTag("harbor." + s.Lab.File.DNSZone + "/officina-integration/image-scan-fixture:conformance")
	if err != nil {
		return "", err
	}
	if err := remote.Write(dst, img, remote.WithContext(ctx), remote.WithAuth(s.Auth)); err != nil {
		return "", fmt.Errorf("push %s: %w", dst, err)
	}
	return dst.Context().String() + "@" + fixture.Digest, nil
}

// Pull reads the image's manifest and layers.
func (s *LabSource) Pull(ctx context.Context, ref string) error {
	r, err := name.ParseReference(ref)
	if err != nil {
		return err
	}
	img, err := remote.Image(r, remote.WithContext(ctx), remote.WithAuth(s.Auth))
	if err != nil {
		return err
	}
	_, err = img.Layers()
	return err
}

// Apply runs apply at a revision.
func (s *LabSource) Apply(ctx context.Context, revision string) (labkit.DeployerResult, error) {
	lab, done, err := s.Lab.WithRevision(revision)
	if err != nil {
		return labkit.DeployerResult{}, err
	}
	defer done()
	res, err := lab.Run(ctx, nil, "apply")
	s.last = res
	return res, err
}

// NewestRecord returns the record of the apply: the one its evidence-record
// lines name, else the newest started since.
func (s *LabSource) NewestRecord(ctx context.Context, since time.Time) (*confkit.RecordInfo, error) {
	return s.Lab.RunRecord(ctx, s.last, since)
}

// PodRunning reports whether the pod is Running.
func (s *LabSource) PodRunning(ctx context.Context, pod string) (bool, error) {
	ns, n, _ := strings.Cut(pod, "/")
	k, err := s.Lab.Kube()
	if err != nil {
		return false, err
	}
	p, err := k.Core.CoreV1().Pods(ns).Get(ctx, n, metav1.GetOptions{})
	if err != nil {
		return false, err
	}
	return p.Status.Phase == corev1.PodRunning, nil
}

// Now returns the current time.
func (s *LabSource) Now() time.Time { return time.Now() }
