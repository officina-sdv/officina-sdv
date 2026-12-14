// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package configinvalid

import (
	"context"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

type fakeSource struct {
	cases   []Case
	answer  func(Case) labkit.DeployerResult
	writes  bool
	state   []string
	planned []string
}

func (f *fakeSource) Cases() ([]Case, error) { return f.cases, nil }
func (f *fakeSource) Plan(_ context.Context, c Case) (labkit.DeployerResult, error) {
	f.planned = append(f.planned, c.Name)
	if f.writes {
		f.state = append(f.state, "install-state.json")
	}
	return f.answer(c), nil
}
func (f *fakeSource) StateFiles() ([]string, error) { return append([]string{}, f.state...), nil }

func correct(c Case) labkit.DeployerResult {
	return labkit.DeployerResult{ExitCode: c.Exit, Stderr: []byte(c.Field + ": " + c.Reason + "\n")}
}

func cases() []Case {
	return []Case{
		{Name: "missing-lab-name", Field: "lab.name", Reason: "required field is missing", Exit: 2},
		{Name: "inline-pem", Field: "certificateAuthority.privateKey", Reason: "secret material must be given as a file path", Exit: 2,
			Contents: [][]byte{[]byte("  privateKey: |\n    bm90IGEgcmVhbCBrZXkgYXQgYWxs\n")}},
	}
}

func TestCorrectRefusalsPass(t *testing.T) {
	f := &fakeSource{cases: cases(), answer: correct}
	rep, err := Evaluate(context.Background(), f)
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v, %v", rep.Verdict, err, rep.Observations)
	}
	if len(f.planned) != 2 {
		t.Errorf("planned = %v", f.planned)
	}
}

func TestRefusalFailures(t *testing.T) {
	cases2 := map[string]struct {
		answer func(Case) labkit.DeployerResult
		writes bool
		want   string
	}{
		"wrong exit":    {func(c Case) labkit.DeployerResult { r := correct(c); r.ExitCode = 3; return r }, false, "exited 3, want 2"},
		"field unnamed": {func(Case) labkit.DeployerResult { return labkit.DeployerResult{ExitCode: 2, Stderr: []byte("invalid")} }, false, "does not name"},
		"content leaked": {func(c Case) labkit.DeployerResult {
			r := correct(c)
			r.Stderr = append(r.Stderr, "bm90IGEgcmVhbCBrZXkgYXQgYWxs"...)
			return r
		}, false, "inline-pem: the output contains file content"},
		"pem printed": {func(c Case) labkit.DeployerResult {
			r := correct(c)
			r.Stdout = []byte("-----BEGIN PRIVATE KEY-----")
			return r
		}, false, "file content"},
		"state written": {correct, true, "changed the deployer's state directory"},
	}
	for name, c := range cases2 {
		t.Run(name, func(t *testing.T) {
			rep, err := Evaluate(context.Background(), &fakeSource{cases: cases(), answer: c.answer, writes: c.writes})
			if err != nil || rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
				t.Errorf("verdict %s, err %v, observations %v, want %q", rep.Verdict, err, rep.Observations, c.want)
			}
		})
	}
}

func TestRepositoryCases(t *testing.T) {
	s := &LabSource{Lab: &confkit.Lab{Deployer: &labkit.ContainerDeployer{ConfigDir: t.TempDir()}}, RepoRoot: "../../../.."}
	cs, err := s.Cases()
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) < 10 || cs[len(cs)-2].Name != MissingSecret || cs[len(cs)-1].Name != KeyMismatch {
		t.Fatalf("cases = %d, last %v", len(cs), cs[len(cs)-1].Name)
	}
	for _, c := range cs {
		if c.Field == "" || c.Reason == "" || c.Exit != 2 {
			t.Errorf("case %+v", c)
		}
	}
}

// The case table holds the profile and existing-cluster refusals.
func TestRepositoryCasesIncludeTheProfileCases(t *testing.T) {
	s := &LabSource{Lab: &confkit.Lab{Deployer: &labkit.ContainerDeployer{ConfigDir: t.TempDir()}}, RepoRoot: "../../../.."}
	cs, err := s.Cases()
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Case{}
	for _, c := range cs {
		byName[c.Name] = c
	}
	want := map[string]string{
		"bad-profile":                         "profile",
		"small-without-conformance":           "profile",
		"small-conformance-false":             "profile",
		"existing-cluster-minimum":            "existingCluster",
		"existing-cluster-with-servers":       "servers",
		"existing-cluster-with-access":        "access",
		"existing-cluster-two-devices":        "existingCluster.cephDevices",
		"existing-cluster-bad-device":         "existingCluster.cephDevices[1].device",
		"existing-cluster-kubeconfig-outside": "existingCluster.kubeconfig.path",
	}
	for name, field := range want {
		c, ok := byName[name]
		if !ok || c.Field != field || c.Exit != 2 {
			t.Errorf("case %s: %+v, want field %s and exit 2", name, c, field)
		}
	}
	if c := byName["small-without-conformance"]; !strings.Contains(c.Reason, "set conformance.enabled: true") {
		t.Errorf("small-without-conformance reason %q", c.Reason)
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}
