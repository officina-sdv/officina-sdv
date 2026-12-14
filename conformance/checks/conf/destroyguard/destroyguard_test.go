// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package destroyguard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// fakeLab refuses and destroys like a correct deployer unless a field
// breaks it; a successful destroy writes an export below the host dir.
type fakeLab struct {
	host          string
	wiped         bool
	acceptsWrong  bool
	badManifest   bool
	noConformance bool
	stateLeft     bool
	changed       []string
}

func (f *fakeLab) LabName() string { return "lab1" }

func (f *fakeLab) ExportDir() (string, string, error) {
	return f.host, "/var/lib/officina-bootloader/exports/x", nil
}

func write(t *testing.T, root, rel, body string) string {
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256([]byte(body))
	return hex.EncodeToString(s[:]) + "  " + rel + "\n"
}

func (f *fakeLab) export(t *testing.T) {
	root := filepath.Join(f.host, "officina-export-lab1-01RUN")
	var m string
	m += write(t, root, "evidence/records/lab1/2026/10/r.json/v1/object", "record")
	if !f.noConformance {
		m += write(t, root, "evidence/conformance/local/2026/11/c.json/v1/object", "run")
	}
	m += write(t, root, "audit/audit/deployer/2026/10/29/a.ndjson/v1/object", "audit")
	if f.badManifest {
		m = strings.Replace(m, m[:8], "00000000", 1)
	}
	if err := os.WriteFile(filepath.Join(root, "MANIFEST.sha256"), []byte(m), 0o600); err != nil {
		t.Fatal(err)
	}
}

type harness struct {
	*fakeLab
	t *testing.T
}

func (h harness) Destroy(_ context.Context, args ...string) (labkit.DeployerResult, error) {
	i := slices.Index(args, "--confirm-lab")
	export := slices.Contains(args, "--export-to")
	switch {
	case !export, slices.Contains(args, "/nonexistent/officina-export"):
		return labkit.DeployerResult{ExitCode: ExitRefused}, nil
	case args[i+1] != "lab1" && !h.acceptsWrong:
		return labkit.DeployerResult{ExitCode: ExitRefused}, nil
	case args[i+1] != "lab1":
		h.wiped = true
		return labkit.DeployerResult{}, nil
	}
	h.export(h.t)
	h.wiped = true
	return labkit.DeployerResult{}, nil
}

func (h harness) ServersChanged(context.Context) ([]string, error) { return h.changed, nil }
func (h harness) Wiped(context.Context) (bool, error)              { return h.wiped, nil }
func (h harness) InstallStatePresent() (bool, error)               { return h.stateLeft, nil }
func (h harness) FirstPlanAt(context.Context) (string, error)      { return "2026-11-01T13:00:00Z", nil }

func evalFake(t *testing.T, f *fakeLab) checks.Report {
	t.Helper()
	f.host = t.TempDir()
	r, err := Evaluate(context.Background(), harness{fakeLab: f, t: t})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDestroyGuardPasses(t *testing.T) {
	if r := evalFake(t, &fakeLab{}); r.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", r.Verdict, r.Observations)
	}
}

func TestDestroyGuardFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		lab  *fakeLab
		want string
	}{
		"wrong lab accepted":       {&fakeLab{acceptsWrong: true}, "wrong lab name"},
		"manifest does not check":  {&fakeLab{badManifest: true}, "sha256sum -c"},
		"no conformance records":   {&fakeLab{noConformance: true}, "evidence/conformance/"},
		"installation record kept": {&fakeLab{stateLeft: true}, "install-state.json"},
		"servers not reset":        {&fakeLab{changed: []string{"node1: /var/lib/rancher"}}, "pre-install snapshot"},
	} {
		t.Run(name, func(t *testing.T) {
			r := evalFake(t, tc.lab)
			if r.Verdict != checks.Fail || !strings.Contains(strings.Join(r.Observations, "\n"), tc.want) {
				t.Errorf("verdict %s, problems %v; want %q", r.Verdict, r.Observations, tc.want)
			}
		})
	}
}
