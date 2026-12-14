// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package installtime

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

type simLab struct {
	profile  string
	took     time.Duration
	reverts  int
	clock    time.Time
	block    bool // apply never returns before the context ends
	applyErr int
}

func (l *simLab) Run(ctx context.Context, _ io.Reader, args ...string) (labkit.DeployerResult, error) {
	if args[0] == "apply" {
		if l.block {
			<-ctx.Done()
			return labkit.DeployerResult{}, ctx.Err()
		}
		l.clock = l.clock.Add(l.took)
		return labkit.DeployerResult{ExitCode: l.applyErr}, nil
	}
	return labkit.DeployerResult{}, nil
}
func (l *simLab) Profile() string              { return l.profile }
func (l *simLab) Revert(context.Context) error { l.reverts++; return nil }
func (l *simLab) Now() time.Time               { return l.clock }
func (l *simLab) Hardware(context.Context) ([]map[string]any, error) {
	return []map[string]any{{"hostname": "node1", "cpuCores": 16}}, nil
}

func TestThreeFastInstallsPass(t *testing.T) {
	l := &simLab{profile: PhysicalProfile, took: 5 * time.Hour}
	rep, err := Evaluate(context.Background(), l, MaxDuration)
	if err != nil || rep.Verdict != checks.Pass || l.reverts != Installs {
		t.Fatalf("verdict %s, err %v, reverts %d: %v", rep.Verdict, err, l.reverts, rep.Observations)
	}
}

func TestInstallTimeFailures(t *testing.T) {
	for name, c := range map[string]struct {
		l     *simLab
		limit time.Duration
		want  string
	}{
		"vm lab":     {&simLab{profile: "small", took: time.Hour}, MaxDuration, "want minimum or reference"},
		"too slow":   {&simLab{profile: PhysicalProfile, took: 9 * time.Hour}, MaxDuration, "took 9h0m0s"},
		"smoke fail": {&simLab{profile: PhysicalProfile, took: time.Hour, applyErr: 5}, MaxDuration, "apply exited 5"},
		"time limit": {&simLab{profile: PhysicalProfile, block: true}, 10 * time.Millisecond, "did not finish within 10ms"},
	} {
		rep, err := Evaluate(context.Background(), c.l, c.limit)
		if err != nil || rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
			t.Errorf("%s: verdict %s, err %v, %v", name, rep.Verdict, err, rep.Observations)
		}
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
	env := &checks.Env{Options: map[string]string{OptionLimit: "soon"}}
	if res := checks.Execute(context.Background(), Check, env); res.Verdict != checks.Error {
		t.Errorf("invalid limit: verdict = %s, want error", res.Verdict)
	}
}
