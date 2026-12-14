// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// releaseList is this release's list of smoke.sso parts that are not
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

// undeliveredLab is a lab of this release: the smoke users sign in with
// their roles, every probe of an undelivered part would fail if it ran.
func undeliveredLab() *fakeSource {
	f := newFake()
	f.toolErr = needs("single sign-on of the tool")
	f.console = Console{}
	f.robots = nil
	f.ci = CIWebLogin{HarborOIDCUser: true}
	// The deployer and the administrators sign in to Harbor locally.
	f.outside = false
	return f
}

const harborOutside = "Harbor's local sign-in refused from outside the cluster"

var wantNotDelivered = []string{
	"single sign-on of argocd", "single sign-on of argo-workflows", "single sign-on of harbor", "single sign-on of openbao",
	"identity provider console administration mapping", "CI robot accounts", "web login of smoke-officina-ci on the tools",
	harborOutside,
}

// This release does not deliver the tools' single sign-on, the identity
// provider console administration mapping or the CI robot accounts; while
// Harbor's single sign-on is not delivered, Harbor's local sign-in stays
// reachable from outside, because the deployer and the administrators use
// it. smoke.sso names each as not delivered in this release without probing
// it, Harbor's local sign-in with that reason, and passes on what exists:
// every stable smoke user signs in with exactly its platform role.
func TestReleaseNamesWhatItDoesNotDeliverAndPassesOnTheRest(t *testing.T) {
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
	// Harbor's local sign-in says why.
	if n := len(rep.Observations); n == len(want) {
		last := rep.Observations[n-1]
		if !strings.HasPrefix(last, want[n-1]+" (") || !strings.Contains(last, "sign in to Harbor locally") || !strings.Contains(last, "rotated at every run") {
			t.Errorf("observation %q, want the reason: local sign-in of the deployer and administrators, admin password rotated at every run", last)
		}
		want[n-1] = last
	}
	if !slices.Equal(rep.Observations, want) {
		t.Errorf("observations\n%q\nwant\n%q", rep.Observations, want)
	}
	if got, _ := rep.Details["notDelivered"].([]string); !slices.Equal(got, wantNotDelivered) {
		t.Errorf("details notDelivered %v, want %v", got, wantNotDelivered)
	}
	if len(f.firstArg) != 0 {
		t.Errorf("%d tool probes ran, want none", len(f.firstArg))
	}
	if len(f.signedIn) != len(PlatformRoles)+1 {
		t.Errorf("signed in %v, want every stable smoke user", f.signedIn)
	}
}

// What exists stays required: a refused sign-in or a wrong role fails the
// check.
func TestReleaseStillRequiresWhatExists(t *testing.T) {
	withList(t, releaseList)
	cases := map[string]struct {
		change func(*fakeSource)
		want   string
	}{
		"refused sign-in": {func(f *fakeSource) { f.users[1].Password = "wrong" }, "sign-in failed"},
		"wrong role":      {func(f *fakeSource) { f.roles["smoke-officina-viewer"] = []string{"officina-admin"} }, "smoke-officina-viewer signed in with platform roles"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := undeliveredLab()
			c.change(f)
			rep := evaluate(t, f)
			if rep.Verdict != checks.Fail || !observed(rep, c.want) {
				t.Errorf("verdict %s observations %v, want %q", rep.Verdict, rep.Observations, c.want)
			}
		})
	}
}

// A part removed from the list is probed and required again: here Harbor's
// single sign-on, whose probe is not available on the lab.
func TestADeliveredPartIsRequiredAgain(t *testing.T) {
	withList(t, slices.DeleteFunc(slices.Clone(releaseList), func(p string) bool { return p == "single sign-on of harbor" }))
	f := undeliveredLab()
	rep := evaluate(t, f)
	if rep.Verdict != checks.Fail || !observed(rep, "harbor: not available on this lab") {
		t.Errorf("verdict %s observations %v, want harbor's probe to fail", rep.Verdict, rep.Observations)
	}
	// No earlier tool signed in: harbor's probe is the first, with no
	// session to reuse.
	if len(f.firstArg) != 1 || !f.firstArg[0] {
		t.Errorf("tool probes %v, want one, for harbor, as the first tool", f.firstArg)
	}
	if observed(rep, "single sign-on of harbor") {
		t.Errorf("harbor still named as not delivered: %v", rep.Observations)
	}
	// With Harbor's single sign-on delivered, its local sign-in must be
	// refused from outside again, although its own entry is still listed.
	if !observed(rep, "Harbor's local sign-in is reachable from outside the cluster") || observed(rep, harborOutside) {
		t.Errorf("observations %v, want Harbor's reachable local sign-in required again", rep.Observations)
	}
}

// The release list names Harbor's local sign-in only together with Harbor's
// single sign-on.
func TestHarborLocalSignInIsListedWithHarborSSO(t *testing.T) {
	if !slices.Contains(releaseList, harborOutside) || !slices.Contains(releaseList, PartToolSSO+"harbor") {
		t.Errorf("release list %q, want %q together with Harbor's single sign-on", releaseList, harborOutside)
	}
}
