// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package artefactmismatch

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

type fakeSource struct {
	exit     int
	fallback bool // a broken deployer that falls back to a tag and runs the image
	noRecord bool
	applied  []Case
}

func (f *fakeSource) Apply(_ context.Context, c Case) (labkit.DeployerResult, error) {
	f.applied = append(f.applied, c)
	return labkit.DeployerResult{ExitCode: f.exit, Stderr: []byte("artefact " + c.Artefact + ": digest mismatch\n")}, nil
}

func (f *fakeSource) NewestRecord(context.Context, time.Time) (*confkit.RecordInfo, error) {
	if f.noRecord {
		return nil, nil
	}
	r := &confkit.RecordInfo{Key: "records/lab1/x.json", SmokeVerdict: "fail"}
	r.Outcome.Result, r.Outcome.StageReached, r.Outcome.ExitCode = "aborted", 3, 8
	r.Outcome.Reason = "artefact " + f.applied[len(f.applied)-1].Artefact + " does not match its locked digest"
	return r, nil
}

func (f *fakeSource) PodsUsing(_ context.Context, a string) ([]string, error) {
	if f.fallback {
		return []string{"test/" + a}, nil
	}
	return nil, nil
}

func (f *fakeSource) Now() time.Time { return time.Now() }

func testCases() []Case {
	return []Case{{Name: "wrong digest", Revision: "abc", Artefact: "docker.io/example/a"}, {Name: "unmirrored", Revision: "def", Artefact: "docker.io/example/b", BlockRegistry: "registry-1.docker.io"}}
}

func TestRefusedArtefactsPass(t *testing.T) {
	f := &fakeSource{exit: 8}
	rep, err := Evaluate(context.Background(), f, testCases())
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	if len(f.applied) != 2 {
		t.Errorf("applied %v", f.applied)
	}
}

func TestArtefactFailures(t *testing.T) {
	for name, c := range map[string]struct {
		f    *fakeSource
		want string
	}{
		"wrong exit": {&fakeSource{exit: 0}, "apply exited 0, want 8"},
		"fallback":   {&fakeSource{exit: 8, fallback: true}, "workloads use docker.io/example/a"},
		"no record":  {&fakeSource{exit: 8, noRecord: true}, "no aborted evidence record"},
	} {
		t.Run(name, func(t *testing.T) {
			rep, err := Evaluate(context.Background(), c.f, testCases())
			if err != nil || rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
				t.Errorf("verdict %s, err %v, %v, want %q", rep.Verdict, err, rep.Observations, c.want)
			}
		})
	}
}

func TestCasesNeedOptions(t *testing.T) {
	if _, err := Cases(&checks.Env{}); err == nil {
		t.Error("cases without options")
	}
	env := &checks.Env{Options: map[string]string{
		OptionWrongDigestRevision: "a", OptionWrongDigestArtefact: "b", OptionUnmirroredRevision: "c",
		OptionUnmirroredArtefact: "d", OptionUnmirroredRegistry: "e",
	}}
	cs, err := Cases(env)
	if err != nil || len(cs) != 2 || cs[1].BlockRegistry != "e" {
		t.Errorf("cases %+v, err %v", cs, err)
	}
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}
