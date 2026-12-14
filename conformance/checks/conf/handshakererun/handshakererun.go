// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package handshakererun is the conformance scenario conf.handshake-rerun:
// every officina-handshake job, and the secret rotation with scope due, run
// twice; the second run reports no change and the numbers of clients,
// secrets and users stay the same. With the S3 store users' keys marked
// older than the maximum age, the storage job still changes nothing: only
// the rotation renews them.
package handshakererun

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.handshake-rerun"

// Check is the registration of conf.handshake-rerun.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// ErrUnavailable marks a part that cannot run on this lab yet.
var ErrUnavailable = errors.New("not available on this lab")

// Jobs are the reconciling handshake jobs, in the order of their waves.
var Jobs = []string{"storage", "openbao", "sso", "harbor", "rgw"}

// RotationScope is the scope of the scheduled rotation.
const RotationScope = "due"

// Counts are the numbers of objects the jobs manage.
type Counts struct {
	Clients int
	Secrets int
	Users   int
}

// Source drives the lab.
type Source interface {
	// RunJob runs one handshake job and returns its output.
	RunJob(ctx context.Context, job string) (string, error)
	// RunRotation runs the secret rotation workflow and returns its output.
	RunRotation(ctx context.Context, scope string) (string, error)
	Counts(ctx context.Context) (Counts, error)
	// AgeStorageKeys marks the S3 store users' keys as rotated longer ago
	// than the maximum age.
	AgeStorageKeys(ctx context.Context) error
	// StorageKeys returns the access key IDs of the S3 store users.
	StorageKeys(ctx context.Context) (map[string]string, error)
}

var newSource = func(env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src)
}

var changesLine = regexp.MustCompile(`(?m)^changes: (\d+)$`)

// Changes reads the "changes: <n>" line of a job's output.
func Changes(out string) (int, error) {
	m := changesLine.FindAllStringSubmatch(out, -1)
	if len(m) == 0 {
		return 0, errors.New("no changes line in the job output")
	}
	return strconv.Atoi(m[len(m)-1][1])
}

// Evaluate runs the scenario and applies the pass rules.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	d := map[string]any{}
	err := evaluate(ctx, src, &p, d)
	if errors.Is(err, ErrUnavailable) {
		p.Addf("%v", err)
		err = nil
	}
	if err != nil {
		return checks.Report{}, err
	}
	return p.Report(d), nil
}

// runAll runs every job and the rotation once and returns the changes of
// each.
func runAll(ctx context.Context, src Source) (map[string]int, error) {
	out := map[string]int{}
	for _, j := range Jobs {
		text, err := src.RunJob(ctx, j)
		if err != nil {
			return nil, err
		}
		if out[j], err = Changes(text); err != nil {
			return nil, fmt.Errorf("job %s: %w", j, err)
		}
	}
	text, err := src.RunRotation(ctx, RotationScope)
	if err != nil {
		return nil, err
	}
	if out["rotate-secrets"], err = Changes(text); err != nil {
		return nil, fmt.Errorf("rotation: %w", err)
	}
	return out, nil
}

func evaluate(ctx context.Context, src Source, p *labkit.Problems, d map[string]any) error {
	if _, err := runAll(ctx, src); err != nil {
		return err
	}
	before, err := src.Counts(ctx)
	if err != nil {
		return err
	}
	second, err := runAll(ctx, src)
	if err != nil {
		return err
	}
	d["secondRun"] = second
	for _, j := range slices.Sorted(maps.Keys(second)) {
		if second[j] != 0 {
			p.Addf("second run of %s reports changes: %d", j, second[j])
		}
	}
	after, err := src.Counts(ctx)
	if err != nil {
		return err
	}
	if after != before {
		p.Addf("counts changed on the second run: %+v, then %+v", before, after)
	}

	keys, err := src.StorageKeys(ctx)
	if err != nil {
		return err
	}
	if err := src.AgeStorageKeys(ctx); err != nil {
		return err
	}
	text, err := src.RunJob(ctx, "storage")
	if err != nil {
		return err
	}
	n, err := Changes(text)
	if err != nil {
		return fmt.Errorf("job storage: %w", err)
	}
	d["storageWithOldKeys"] = n
	if n != 0 {
		p.Addf("the storage job with keys beyond the maximum age reports changes: %d", n)
	}
	now, err := src.StorageKeys(ctx)
	if err != nil {
		return err
	}
	if !maps.Equal(keys, now) {
		p.Addf("the storage job replaced S3 store keys")
	}
	return nil
}
