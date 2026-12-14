// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// releaseList is this release's list of smoke.audit parts that are not
// delivered. The other tests of the package judge every part, as on a
// release that delivers them all; the tests below put the list back.
var releaseList []string

func TestMain(m *testing.M) {
	releaseList = labkit.NotDeliveredParts[Name]
	delete(labkit.NotDeliveredParts, Name)
	os.Exit(m.Run())
}

func withList(t *testing.T, parts []string) {
	t.Helper()
	labkit.NotDeliveredParts[Name] = parts
	t.Cleanup(func() { delete(labkit.NotDeliveredParts, Name) })
}

// undeliveredLab is a lab of this release: every probe of an undelivered
// part would fail if it ran.
func undeliveredLab() *fakeSource {
	f := good()
	f.noIdentity = true
	f.canary = true
	f.verified = false
	return f
}

var wantNotDelivered = []string{
	"identity-provider LOGIN event", "identity-provider ADMIN_EVENT event", "deployer deployer.versions event", "secret-store read event",
	"secret-store streams", "break-glass keycloak/break-glass", "break-glass harbor/admin", "unverified-identity refusal",
	"alert acknowledgement", "canary search",
}

// smoke.audit verifies the audit event sources this release delivers (the
// GitOps sync event reaches the bucket in time, with who, what, when and
// result; the stored event cannot be removed; the file audit volume has
// room) and names every other part as not delivered in this release
// without running it. The deployer's own deployer.versions event is one of
// them, so the WORM attack targets the stored GitOps event of this run.
func TestReleaseVerifiesWhatExistsAndNamesTheRest(t *testing.T) {
	withList(t, releaseList)
	f := undeliveredLab()
	rep := evaluate(t, f)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	want := make([]string, 0, len(wantNotDelivered))
	for _, p := range wantNotDelivered {
		want = append(want, p+": not delivered in this release")
	}
	if !slices.Equal(rep.Observations, want) {
		t.Errorf("observations\n%q\nwant\n%q", rep.Observations, want)
	}
	if got, _ := rep.Details["notDelivered"].([]string); !slices.Equal(got, wantNotDelivered) {
		t.Errorf("details notDelivered %v, want %v", got, wantNotDelivered)
	}
	if !slices.Equal(f.caused, []string{"gitops gitops.sync"}) {
		t.Errorf("caused %v, want only the GitOps sync event", f.caused)
	}
	if !strings.HasPrefix(f.attacked, "audit/gitops/") {
		t.Errorf("WORM attack on %q, want the stored GitOps event", f.attacked)
	}
	if rep.Details["rightsProof"] != true || rep.Details["deleteRefused"] != true {
		t.Errorf("WORM details %v", rep.Details)
	}
}

// What exists stays required.
func TestReleaseStillRequiresWhatExists(t *testing.T) {
	withList(t, releaseList)
	cases := map[string]struct {
		change func(*fakeSource)
		want   string
	}{
		"gitops event missing": {func(f *fakeSource) { f.missing[SourceGitOps] = true }, "no gitops gitops.sync event"},
		"late gitops event":    {func(f *fakeSource) { f.late = true }, "the gitops gitops.sync event took 6m0s"},
		"event deleted":        {func(f *fakeSource) { f.worm.DeleteRefused = false }, "delete refused false"},
		"audit volume full":    {func(f *fakeSource) { f.free = 15 }, "15.0% free"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := undeliveredLab()
			c.change(f)
			rep := evaluate(t, f)
			if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
				t.Errorf("verdict %s observations %v, want %q", rep.Verdict, rep.Observations, c.want)
			}
		})
	}
}

// A part removed from the list runs and is required again: here the
// deployer's event, whose verified identity is then checked as well.
func TestADeliveredPartIsRequiredAgain(t *testing.T) {
	withList(t, slices.DeleteFunc(slices.Clone(releaseList), func(p string) bool { return p == "deployer deployer.versions event" }))
	f := undeliveredLab()
	f.noIdentity = false
	rep := evaluate(t, f)
	if !slices.Contains(f.caused, "deployer deployer.versions") {
		t.Errorf("caused %v, want the deployer event", f.caused)
	}
	if !strings.HasPrefix(f.attacked, "audit/deployer/") {
		t.Errorf("WORM attack on %q, want the deployer event", f.attacked)
	}
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "the deployer event is not verified") {
		t.Errorf("verdict %s observations %v", rep.Verdict, rep.Observations)
	}
}

// While the deployer's event is not delivered the check needs no deployer
// image; once it is delivered, a run without one cannot reach the deployer.
func TestDeployerNeededOnlyForItsEvent(t *testing.T) {
	withList(t, releaseList)
	if d, err := labDeployer(&checks.Env{}); err != nil || d != nil {
		t.Errorf("not delivered: deployer %v, error %v, want neither", d, err)
	}
	withList(t, nil)
	if _, err := labDeployer(&checks.Env{}); err == nil || !strings.Contains(err.Error(), "no deployer image for this run") {
		t.Errorf("delivered: error %v, want the missing deployer image", err)
	}
}
