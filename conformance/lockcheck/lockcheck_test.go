// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/lockcheck"
)

const td = "../testdata/lock"

func input(lock, approvals string) lockcheck.LockInput {
	return lockcheck.LockInput{
		LockPath:      filepath.Join(td, lock+".yaml"),
		ApprovalsPath: filepath.Join(td, "approvals", approvals+".yaml"),
		Root:          td,
		SBOMDir:       filepath.Join(td, "sbom"),
	}
}

func run(t *testing.T, in lockcheck.LockInput) *lockcheck.LockReport {
	t.Helper()
	rep, err := lockcheck.LockCheck(in)
	if err != nil {
		t.Fatalf("lock check: %v", err)
	}
	return rep
}

func rules(rep *lockcheck.LockReport) []string {
	var out []string
	for _, f := range rep.Findings {
		out = append(out, f.Rule)
	}
	return out
}

func requireClean(t *testing.T, rep *lockcheck.LockReport) {
	t.Helper()
	if len(rep.Findings) != 0 {
		t.Fatalf("expected no findings, got %+v", rep.Findings)
	}
}

func requireRule(t *testing.T, rep *lockcheck.LockReport, rule string) {
	t.Helper()
	if !slices.Contains(rules(rep), rule) {
		t.Fatalf("expected a %s finding, got %+v", rule, rep.Findings)
	}
}

func TestValidLockPasses(t *testing.T) {
	in := input("valid", "valid")
	in.Rendered = []string{filepath.Join(td, "rendered", "by-digest.yaml")}
	in.ImageDir = filepath.Join(td, "image", "with-notices")
	requireClean(t, run(t, in))
}

func TestLockFixturesFail(t *testing.T) {
	cases := []struct {
		lock, approvals, rule string
	}{
		{"floating-tag", "valid", lockcheck.RuleFloatingTag},
		{"version-range", "valid", lockcheck.RuleSchema},
		{"latest", "valid", lockcheck.RuleSchema},
		{"missing-digest", "valid", lockcheck.RuleSchema},
		{"builtfrom-not-sha", "valid", lockcheck.RuleSchema},
		{"image-not-in-lock", "valid", lockcheck.RuleNotInLock},
		{"gpl-without-approval", "valid", lockcheck.RuleGPLWithoutApproval},
		{"gpl-wrong-scope", "valid", lockcheck.RuleApprovalScope},
		{"non-osi-licence", "valid", lockcheck.RuleNonOSI},
		{"all-gpl-or", "valid", lockcheck.RuleGPLWithoutApproval},
		// Distribution packages.
		{"gpl-os-package-in-base-image", "without-class", lockcheck.RuleDistributionNotApproved},
		{"gpl-locked-directly", "valid", lockcheck.RuleGPLWithoutApproval},
		{"gpl-distro-package-unpinned-source-no-snapshot", "valid", lockcheck.RuleDistributionUnpinned},
		{"gpl-distro-package-unpinned-source-floating-url", "valid", lockcheck.RuleSchema},
		{"gpl-distro-package-unpinned-source-not-on-list", "valid", lockcheck.RuleDistributionUnpinned},
		{"gpl-distro-package-list-checksum-mismatch", "valid", lockcheck.RulePackageListChecksum},
		{"gpl-language-package-in-sbom", "valid", lockcheck.RuleLanguagePackageGPL},
		{"image-without-sbom", "valid", lockcheck.RuleSBOMMissing},
		{"sbom-checksum-mismatch", "valid", lockcheck.RuleSBOMChecksum},
	}
	for _, c := range cases {
		t.Run(c.lock+"+"+c.approvals, func(t *testing.T) {
			requireRule(t, run(t, input(c.lock, c.approvals)), c.rule)
		})
	}
}

func TestLockFixturesPass(t *testing.T) {
	cases := []struct{ lock, approvals string }{
		// OS packages of a locked base or upstream image, and the same base
		// package in a project image, under the class entry.
		{"gpl-os-package-in-base-image", "valid"},
		// A GPL package installed from the pinned snapshot and on its list.
		{"gpl-distro-package-from-snapshot", "valid"},
		// An OR group with an OSI, non-GPL alternative needs no approval.
		{"dual-licence-or", "without-class"},
		// An all-GPL OR group passes with its own component entry.
		{"all-gpl-or", "all-gpl-or-approved"},
	}
	for _, c := range cases {
		t.Run(c.lock+"+"+c.approvals, func(t *testing.T) {
			requireClean(t, run(t, input(c.lock, c.approvals)))
		})
	}
}

func TestInvalidApprovalsFail(t *testing.T) {
	for _, a := range []string{"short-rationale", "no-conditions", "class-without-licences", "class-with-component"} {
		t.Run(a, func(t *testing.T) {
			requireRule(t, run(t, input("valid", a)), lockcheck.RuleApprovalsSchema)
		})
	}
}

func TestElectedLicences(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(td, "expected-elected.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var want struct {
		Elected   map[string]string `json:"elected"`
		NoElected []string          `json:"noElected"`
	}
	if err := yaml.UnmarshalStrict(raw, &want); err != nil {
		t.Fatal(err)
	}
	dual := run(t, input("dual-licence-or", "without-class"))
	if got := dual.Elected["cilium"]; got != want.Elected["cilium"] {
		t.Errorf("elected licence of cilium: got %q, want %q", got, want.Elected["cilium"])
	}
	all := run(t, input("all-gpl-or", "all-gpl-or-approved"))
	for _, name := range want.NoElected {
		if got, ok := all.Elected[name]; ok {
			t.Errorf("%s has elected licence %q, want none", name, got)
		}
	}
}

func TestElectLicence(t *testing.T) {
	cases := []struct {
		expr, elected string
		approval      []string
	}{
		{"Apache-2.0", "Apache-2.0", nil},
		{"Apache-2.0 AND (GPL-2.0-only OR BSD-2-Clause)", "Apache-2.0 AND BSD-2-Clause", nil},
		{"GPL-2.0-only OR MIT", "MIT", nil},
		{"MIT OR BSD-3-Clause", "MIT", nil},
		{"(MIT OR GPL-3.0-only) AND (BSD-2-Clause OR Apache-2.0)", "MIT AND BSD-2-Clause", nil},
		{"GPL-2.0-only OR GPL-3.0-only", "", []string{"GPL-2.0-only", "GPL-3.0-only"}},
		{"Apache-2.0 AND GPL-3.0-or-later", "Apache-2.0 AND GPL-3.0-or-later", []string{"GPL-3.0-or-later"}},
		{"AGPL-3.0-only", "AGPL-3.0-only", []string{"AGPL-3.0-only"}},
		{"LGPL-2.1-or-later", "LGPL-2.1-or-later", nil},
	}
	for _, c := range cases {
		t.Run(c.expr, func(t *testing.T) {
			e, err := lockcheck.ElectLicence(c.expr)
			if err != nil {
				t.Fatal(err)
			}
			if e.Elected != c.elected {
				t.Errorf("elected: got %q, want %q", e.Elected, c.elected)
			}
			if !slices.Equal(e.NeedsApproval, c.approval) {
				t.Errorf("needs approval: got %v, want %v", e.NeedsApproval, c.approval)
			}
			if len(e.NonOSI) != 0 {
				t.Errorf("non-OSI: %v", e.NonOSI)
			}
		})
	}
	e, err := lockcheck.ElectLicence("BUSL-1.1 OR SSPL-1.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(e.NonOSI) != 2 || e.Elected != "" {
		t.Errorf("non-OSI alternatives: got %+v", e)
	}
	for _, bad := range []string{"", "MIT AND", "(MIT OR Apache-2.0", "MIT OR OR Apache-2.0"} {
		if _, err := lockcheck.ElectLicence(bad); err == nil {
			t.Errorf("malformed expression %q accepted", bad)
		}
	}
}

func TestRenderedReferences(t *testing.T) {
	cases := []struct{ file, rule string }{
		{"by-digest", ""},
		{"by-tag", lockcheck.RuleNotByDigest},
		{"unknown-image", lockcheck.RuleNotInLock},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			in := input("valid", "valid")
			in.Rendered = []string{filepath.Join(td, "rendered", c.file+".yaml")}
			rep := run(t, in)
			if c.rule == "" {
				requireClean(t, rep)
				return
			}
			requireRule(t, rep, c.rule)
		})
	}
}

func TestDeployerImageContent(t *testing.T) {
	cases := []struct{ dir, rule string }{
		{"with-notices", ""},
		{"without-notices", lockcheck.RuleImageNotices},
		{"without-copyright", lockcheck.RuleImageCopyright},
	}
	for _, c := range cases {
		t.Run(c.dir, func(t *testing.T) {
			in := input("valid", "valid")
			in.ImageDir = filepath.Join(td, "image", c.dir)
			rep := run(t, in)
			if c.rule == "" {
				requireClean(t, rep)
				return
			}
			requireRule(t, rep, c.rule)
		})
	}
}

func TestRegisteredCheckFailsWithoutLock(t *testing.T) {
	c, ok := checks.Default.Lookup("ci.lockcheck")
	if !ok {
		t.Fatal("ci.lockcheck is not registered")
	}
	if c.Suite != checks.SuiteOffline {
		t.Fatalf("suite: got %s", c.Suite)
	}
	r := checks.Execute(context.Background(), c, &checks.Env{RepoRoot: t.TempDir()})
	if r.Verdict != checks.Fail {
		t.Fatalf("verdict: got %s, want fail (observations %v)", r.Verdict, r.Observations)
	}
	if !strings.Contains(strings.Join(r.Observations, "\n"), "components.lock.yaml") {
		t.Fatalf("no observation names the missing lock: %v", r.Observations)
	}
}
