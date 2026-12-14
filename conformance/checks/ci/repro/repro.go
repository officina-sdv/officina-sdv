// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package repro implements the offline check ci.repro: each project image is
// built twice from the same commit in clean builders, with SOURCE_DATE_EPOCH
// set to the commit time and timestamps rewritten, and the two image digests
// must be identical.
package repro

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// Name is the public name of the check.
const Name = "ci.repro"

// ErrNotImplemented is kept for callers written against the earlier stub.
var ErrNotImplemented = errors.New("not implemented")

// Image is one project image and its Containerfile, relative to the
// repository root. The build context is the repository root.
type Image struct {
	Name          string
	Containerfile string
}

// BuildRequest describes one clean build.
type BuildRequest struct {
	ContextDir      string
	Containerfile   string
	SourceDateEpoch int64
	BuildArgs       map[string]string
}

// Builder builds an image in a fresh builder and returns its digest.
type Builder interface {
	Build(ctx context.Context, req BuildRequest) (digest string, err error)
}

// Options configures one run of the check.
type Options struct {
	RepoRoot string
	// Images defaults to Images().
	Images  []Image
	Builder Builder
	// SourceDateEpoch defaults to the commit time of HEAD.
	SourceDateEpoch int64
	// BuildOnly builds each image once without comparing.
	BuildOnly bool
}

// Images returns the project images.
func Images() []Image {
	return []Image{
		{Name: "officina-bootloader", Containerfile: "bootloader/Containerfile"},
		{Name: "officina-handshake", Containerfile: "cmd/officina-handshake/Containerfile"},
		{Name: "officina-sweeper", Containerfile: "cmd/officina-sweeper/Containerfile"},
	}
}

// CommitTime returns the committer time of HEAD in seconds since the epoch.
func CommitTime(ctx context.Context, repoRoot string) (int64, error) {
	out, err := git(ctx, repoRoot, "log", "-1", "--format=%ct", "HEAD")
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(out, 10, 64)
}

// HeadRevision returns the commit of HEAD.
func HeadRevision(ctx context.Context, repoRoot string) (string, error) {
	return git(ctx, repoRoot, "rev-parse", "HEAD")
}

func git(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return "", fmt.Errorf("git %s: %s", strings.Join(args, " "), strings.TrimSpace(string(ee.Stderr)))
		}
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out)), nil
}

// Check runs the check.
func Check(ctx context.Context, opt Options) (checks.Report, error) {
	images := opt.Images
	if images == nil {
		images = Images()
	}
	var findings []string
	var toBuild []Image
	for _, img := range images {
		if _, err := os.Stat(filepath.Join(opt.RepoRoot, filepath.FromSlash(img.Containerfile))); err != nil {
			findings = append(findings, fmt.Sprintf("%s: %s missing", img.Name, img.Containerfile))
			continue
		}
		toBuild = append(toBuild, img)
	}

	results := []map[string]any{}
	if len(toBuild) > 0 {
		epoch := opt.SourceDateEpoch
		if epoch == 0 {
			t, err := CommitTime(ctx, opt.RepoRoot)
			if err != nil {
				return checks.Report{}, fmt.Errorf("commit time for SOURCE_DATE_EPOCH: %w", err)
			}
			epoch = t
		}
		args := map[string]string{}
		if rev, err := HeadRevision(ctx, opt.RepoRoot); err == nil {
			args["VCS_REVISION"] = rev
		}
		builds := 2
		if opt.BuildOnly {
			builds = 1
		}
		for _, img := range toBuild {
			req := BuildRequest{ContextDir: opt.RepoRoot, Containerfile: img.Containerfile, SourceDateEpoch: epoch, BuildArgs: args}
			var digests []string
			var buildErr error
			for range builds {
				d, err := opt.Builder.Build(ctx, req)
				if err != nil {
					buildErr = err
					break
				}
				digests = append(digests, d)
			}
			results = append(results, map[string]any{"image": img.Name, "digests": digests})
			switch {
			case buildErr != nil:
				findings = append(findings, fmt.Sprintf("%s: build failed: %v", img.Name, buildErr))
			case !opt.BuildOnly && digests[0] != digests[1]:
				findings = append(findings, fmt.Sprintf("%s: not reproducible: %s and %s", img.Name, digests[0], digests[1]))
			}
		}
	}

	details := map[string]any{"images": results, "buildOnly": opt.BuildOnly}
	if len(findings) > 0 {
		return checks.Report{Verdict: checks.Fail, Details: details, Observations: findings}, nil
	}
	return checks.Report{Verdict: checks.Pass, Details: details}, nil
}

// refusingBuilder fails every build with the reason the locked BuildKit image
// is not available.
type refusingBuilder struct{ err error }

func (r refusingBuilder) Build(context.Context, BuildRequest) (string, error) {
	return "", fmt.Errorf("locked BuildKit image: %w", r.err)
}

func init() {
	checks.Register(checks.Check{
		Name:  Name,
		Suite: checks.SuiteOffline,
		Run: func(ctx context.Context, env *checks.Env) (checks.Report, error) {
			b := BuildxBuilder{Network: os.Getenv("OFFICINA_REPRO_NETWORK")}
			// The builders run the locked BuildKit image. Without the lock
			// entry the check still runs and reports missing Containerfiles,
			// but builds nothing on an unlocked BuildKit.
			img, lockErr := LockedBuildKit(env.RepoRoot)
			b.Image = img
			var builder Builder = b
			if lockErr != nil {
				builder = refusingBuilder{lockErr}
			}
			return Check(ctx, Options{
				RepoRoot:  env.RepoRoot,
				Builder:   builder,
				BuildOnly: env.Option("build-only") == "true",
			})
		},
	})
}
