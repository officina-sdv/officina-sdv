// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package interrupted

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// fakeLab resumes every interruption unless a field breaks it.
type fakeLab struct {
	point       FaultPoint
	files       []string
	shares      confkit.Shares
	reinit      int
	stuckAt     FaultPoint // the apply after this fault point fails
	noReinit    bool       // case 1 records no re-initialisation
	twoFiles    bool       // case 1 writes two hand-over files
	secondShow  bool       // case 2 shows the share sets again
	smokeFails  bool
	sharesTyped [][]string
	unavailable bool
}

func newFake() *fakeLab {
	return &fakeLab{shares: confkit.Shares{
		UnsealKey: []string{"unseal-key:1:a", "unseal-key:2:b", "unseal-key:3:c"},
		Recovery:  []string{"recovery:1:a", "recovery:2:b", "recovery:3:c"},
	}}
}

func (f *fakeLab) ResetToEmpty(context.Context) error {
	f.files, f.point = nil, ""
	return nil
}

func (f *fakeLab) Interrupt(_ context.Context, at FaultPoint) error {
	if f.unavailable {
		return needs("fault points")
	}
	f.point = at
	if at == DuringConfiguration {
		f.files = []string{"recovery-shares-r1.txt"}
	}
	return nil
}

func (f *fakeLab) RebootDuringStage1(context.Context) (labkit.DeployerResult, error) {
	f.point = InStage(1)
	return labkit.DeployerResult{ExitCode: 1}, nil
}

func (f *fakeLab) Apply(_ context.Context, shares []string) (labkit.DeployerResult, error) {
	f.sharesTyped = append(f.sharesTyped, shares)
	if f.point != "" && f.point == f.stuckAt {
		return labkit.DeployerResult{ExitCode: 1}, nil
	}
	switch f.point {
	case AfterInit:
		f.files = append(f.files, "recovery-shares-r2.txt")
		if f.twoFiles {
			f.files = append(f.files, "recovery-shares-r3.txt")
		}
		if !f.noReinit {
			f.reinit++
		}
	case DuringConfiguration:
		if f.secondShow {
			f.shares.Recovery = append(f.shares.Recovery, "recovery:4:d")
		}
	}
	f.point = ""
	return labkit.DeployerResult{}, nil
}

func (f *fakeLab) HandoverFiles() ([]string, error)          { return f.files, nil }
func (f *fakeLab) HandoverShares() (confkit.Shares, error)   { return f.shares, nil }
func (f *fakeLab) ReinitEvents(context.Context) (int, error) { return f.reinit, nil }
func (f *fakeLab) Smoke(context.Context) (bool, error)       { return !f.smokeFails, nil }

func (f *fakeLab) MoveHandoverAway() ([]string, error) {
	f.files = nil
	return f.shares.Recovery, nil
}

func (f *fakeLab) RecoverUnsealKey(context.Context) (labkit.DeployerResult, error) {
	return labkit.DeployerResult{}, nil
}

func evalFake(t *testing.T, f *fakeLab) checks.Report {
	t.Helper()
	r, err := Evaluate(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestInterruptedPasses(t *testing.T) {
	f := newFake()
	r := evalFake(t, f)
	if r.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", r.Verdict, r.Observations)
	}
	// Recovery shares, never unseal-key shares, are typed when the file is gone.
	typed := slices.IndexFunc(f.sharesTyped, func(s []string) bool { return len(s) > 0 })
	if typed < 0 || len(f.sharesTyped[typed]) != 3 || !strings.HasPrefix(f.sharesTyped[typed][0], "recovery:") {
		t.Errorf("shares typed %v", f.sharesTyped)
	}
}

func TestInterruptedFailures(t *testing.T) {
	cases := map[string]struct {
		breakIt func(f *fakeLab)
		want    string
	}{
		"apply after a stage-3 kill fails": {func(f *fakeLab) { f.stuckAt = InStage(3) }, "killed in stage 3"},
		"no re-initialisation event":       {func(f *fakeLab) { f.noReinit = true }, ReinitAction},
		"two new hand-over files":          {func(f *fakeLab) { f.twoFiles = true }, "want exactly one"},
		"a second hand-over":               {func(f *fakeLab) { f.secondShow = true }, "second hand-over"},
		"smoke fails":                      {func(f *fakeLab) { f.smokeFails = true }, "smoke does not pass"},
		"no fault points":                  {func(f *fakeLab) { f.unavailable = true }, "needs fault points"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFake()
			tc.breakIt(f)
			r := evalFake(t, f)
			if r.Verdict != checks.Fail {
				t.Fatalf("verdict %s, want fail", r.Verdict)
			}
			if !strings.Contains(strings.Join(r.Observations, "\n"), tc.want) {
				t.Errorf("problems %v lack %q", r.Observations, tc.want)
			}
		})
	}
}

func TestFaultPointNames(t *testing.T) {
	if InStage(2) != "stage-2" {
		t.Errorf("stage fault point %q", InStage(2))
	}
}

// The lab source moves the hand-over files off the state volume and keeps
// their shares for the recovery afterwards.
func TestLabSourceMovesTheHandoverAway(t *testing.T) {
	state := t.TempDir()
	dir := filepath.Join(state, "handover")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := "unseal-key:1:a\nunseal-key:2:b\nunseal-key:3:c\nrecovery:1:x\nrecovery:2:y\nrecovery:3:z\n"
	if err := os.WriteFile(filepath.Join(dir, "recovery-shares-r1.txt"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &LabSource{Lab: &confkit.Lab{Deployer: &labkit.ContainerDeployer{StateDir: state}, File: &driver.LabFile{}}}
	shares, err := s.MoveHandoverAway()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(s.moved) })
	if len(shares) != 3 || shares[0] != "recovery:1:x" {
		t.Errorf("recovery shares %v", shares)
	}
	if files, _ := s.HandoverFiles(); len(files) != 0 {
		t.Errorf("hand-over files left %v", files)
	}
	if moved, err := confkit.ReadShares(s.moved); err != nil || len(moved.UnsealKey) != 3 {
		t.Errorf("moved shares %v, err %v", moved, err)
	}
	if err := s.ResetToEmpty(context.Background()); err == nil {
		t.Error("reset without an empty snapshot accepted")
	}
	if err := s.Interrupt(context.Background(), AfterInit); err == nil {
		t.Error("fault point without the lab driver accepted")
	}
}
