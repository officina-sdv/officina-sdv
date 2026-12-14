// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package firstadmin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// fakeRealm keeps the first administrator's password and required action.
type fakeRealm struct {
	password   string
	mustChange bool
	keepOTP    bool
	noForce    bool
	sso        bool
	changedTo  string
}

func (f *fakeRealm) OneTimePassword(context.Context) (string, string, error) {
	return "admin@example.org", "one-time-0123456789", nil
}

func (f *fakeRealm) SignIn(_ context.Context, _, pw string) (SignIn, error) {
	ok := pw == f.password || (f.keepOTP && pw == "one-time-0123456789")
	return SignIn{Accepted: ok, PasswordChangeForced: ok && f.mustChange && !f.noForce}, nil
}

func (f *fakeRealm) ChangePassword(_ context.Context, _, old, pw string) error {
	if old == f.password {
		f.password, f.mustChange, f.changedTo = pw, false, pw
	}
	return nil
}

func (f *fakeRealm) SingleSignOn(_ context.Context, _, pw string) (bool, error) {
	return f.sso && pw == f.password, nil
}

func newFake() *fakeRealm {
	return &fakeRealm{password: "one-time-0123456789", mustChange: true, sso: true}
}

func TestFirstSignInPasses(t *testing.T) {
	f := newFake()
	rep, err := Evaluate(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	out, _ := json.Marshal(rep)
	if strings.Contains(string(out), "one-time-0123456789") || strings.Contains(string(out), f.changedTo) {
		t.Error("the report holds a password")
	}
}

func TestFailures(t *testing.T) {
	for name, c := range map[string]struct {
		breakIt func(f *fakeRealm)
		want    string
	}{
		"no forced change": {func(f *fakeRealm) { f.noForce = true }, "password change forced false"},
		"OTP still valid":  {func(f *fakeRealm) { f.keepOTP = true }, "accepted after the change"},
		"no SSO":           {func(f *fakeRealm) { f.sso = false }, "single sign-on false"},
	} {
		f := newFake()
		c.breakIt(f)
		rep, err := Evaluate(context.Background(), f)
		if err != nil {
			t.Fatal(err)
		}
		ok := false
		for _, o := range rep.Observations {
			ok = ok || strings.Contains(o, c.want)
		}
		if rep.Verdict != checks.Fail || !ok {
			t.Errorf("%s: verdict %s, %v; want fail with %q", name, rep.Verdict, rep.Observations, c.want)
		}
	}
}

func TestLabWithoutFirstAdministratorFails(t *testing.T) {
	rep, err := Evaluate(context.Background(), &LabSource{})
	if err != nil || rep.Verdict != checks.Fail {
		t.Errorf("verdict %s, %v", rep.Verdict, err)
	}
}
