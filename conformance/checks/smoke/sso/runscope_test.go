// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// smoke.sso hands the stable smoke users' names and passwords to later
// checks of the run through the run share, and never puts a password into
// its details.
func TestSmokeUsersSharedWithLaterChecks(t *testing.T) {
	f := newFake()
	share := checks.NewShare()
	rep, err := EvaluateIn(context.Background(), f, "01M6RUN", share)
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	for _, r := range Roles {
		name, ok := share.Get(checks.ShareSmokeUsername(r))
		pw, okPW := share.Get(checks.ShareSmokePassword(r))
		if !ok || string(name) != "smoke-"+r || !okPW || string(pw) != "pw-"+r {
			t.Errorf("%s: share holds %q/%t and a password %t", r, name, ok, okPW)
		}
	}
	for k, v := range rep.Details {
		if s, ok := v.(string); ok && s == "pw-officina-admin" {
			t.Errorf("detail %s holds a password", k)
		}
	}
	if users, ok := rep.Details["smokeUsers"].([]SignInResult); ok {
		for _, u := range users {
			if u.Username == "" {
				t.Errorf("smoke user detail without a name: %+v", u)
			}
		}
	}
}
