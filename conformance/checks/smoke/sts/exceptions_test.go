// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package sts

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The object store operator's own admin-ops user is the only static-key
// exception; the check names it with its reason in its details.
func TestOperatorAdminOpsUserIsTheOnlyException(t *testing.T) {
	f := newStore()
	f.auditor = true
	f.users = append(f.users, "rgw-admin-ops-user")
	rep := evaluate(t, f)
	if rep.Verdict != "pass" {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	ex, ok := rep.Details["staticKeyExceptions"].([]StaticKeyException)
	if !ok || len(ex) != 1 {
		t.Fatalf("staticKeyExceptions %#v, want exactly one", rep.Details["staticKeyExceptions"])
	}
	e := ex[0]
	if e.User != "rgw-admin-ops-user" || !e.HoldsKey {
		t.Errorf("exception %+v", e)
	}
	for _, want := range []string{"object store operator", "not rotated", "risk accepted for this release"} {
		if !strings.Contains(e.Reason, want) {
			t.Errorf("reason %q lacks %q", e.Reason, want)
		}
	}
	users := rep.Details["staticKeyUsers"].([]string)
	if len(users) != 3 {
		t.Errorf("staticKeyUsers %v, want every holder listed", users)
	}

	// The exception is shown even when the user holds no key.
	rep = evaluate(t, func() *fakeStore { g := newStore(); g.auditor = true; return g }())
	if ex := rep.Details["staticKeyExceptions"].([]StaticKeyException); len(ex) != 1 || ex[0].HoldsKey {
		t.Errorf("exception without a key %+v", ex)
	}
}

// Nothing broader than that one name is excepted.
func TestNoOtherOperatorUserIsExcepted(t *testing.T) {
	for _, u := range []string{"rgw-admin-ops-user-2", "rgw-admin-ops", "rook-ceph-internal", "dashboard-admin"} {
		t.Run(u, func(t *testing.T) {
			f := newStore()
			f.auditor = true
			f.users = append(f.users, u)
			rep := evaluate(t, f)
			if rep.Verdict != "fail" || !strings.Contains(strings.Join(rep.Observations, "\n"), "user "+u+" holds a static key") {
				t.Errorf("verdict %s, observations %v", rep.Verdict, rep.Observations)
			}
		})
	}
}

// smokeTokens is the identity provider of the stable smoke users.
type smokeTokens struct {
	creds   map[string]string
	refuse  map[string]error
	credErr error
	asked   []string
}

func (s *smokeTokens) Credentials(context.Context) (map[string]string, error) {
	return s.creds, s.credErr
}

func (s *smokeTokens) Token(_ context.Context, user, password string) (string, error) {
	s.asked = append(s.asked, user)
	if err := s.refuse[user]; err != nil {
		return "", err
	}
	if s.creds[user] != password {
		return "", errors.New("status 401")
	}
	return "idp:" + user, nil
}

// The auditor role is probed with the stable smoke auditor's token and the
// refusal with the stable user without a platform role.
func TestAuditorTokensOfTheStableSmokeUsers(t *testing.T) {
	ctx := context.Background()
	st := &smokeTokens{creds: map[string]string{"smoke-officina-auditor": "pw-a", "smoke-norole": "pw-n", "smoke-officina-admin": "pw-x"}}
	src := &LabSource{Smoke: st}
	tok, err := src.AuditorToken(ctx)
	if err != nil || tok != "idp:smoke-officina-auditor" {
		t.Errorf("auditor token %q, %v", tok, err)
	}
	tok, err = src.UnprivilegedToken(ctx)
	if err != nil || tok != "idp:smoke-norole" {
		t.Errorf("unprivileged token %q, %v", tok, err)
	}
	if strings.Join(st.asked, ",") != "smoke-officina-auditor,smoke-norole" {
		t.Errorf("signed in as %v", st.asked)
	}
}

// Without the smoke users, or when a sign-in is refused, the auditor part
// fails with the reason; the rest of the check still runs.
func TestAuditorTokenUnavailable(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		src  *LabSource
		want string
	}{
		"no conformance": {&LabSource{}, "identity provider"},
		"no secret":      {&LabSource{Smoke: &smokeTokens{credErr: errors.New("secret officina-conformance/officina-conformance-smoke-users not found")}}, "smoke-users"},
		"no auditor":     {&LabSource{Smoke: &smokeTokens{creds: map[string]string{"smoke-norole": "pw"}}}, "smoke-officina-auditor"},
		"refused": {&LabSource{Smoke: &smokeTokens{creds: map[string]string{"smoke-officina-auditor": "pw"},
			refuse: map[string]error{"smoke-officina-auditor": errors.New("status 400 (invalid_grant)")}}}, "invalid_grant"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := c.src.AuditorToken(ctx)
			if !errors.Is(err, ErrNoIdentityProvider) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %v, want ErrNoIdentityProvider naming %q", err, c.want)
			}
		})
	}
}

// A refused token of the user without a platform role is a failed part, not
// an error of the whole check.
func TestUnprivilegedTokenRefusalFailsThePart(t *testing.T) {
	f := &noPlainStore{fakeStore: newStore()}
	f.auditor = true
	rep, err := Evaluate(context.Background(), f, "01RUN", true)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != "fail" || !strings.Contains(strings.Join(rep.Observations, "\n"), "smoke-norole") {
		t.Errorf("verdict %s, observations %v", rep.Verdict, rep.Observations)
	}
}

type noPlainStore struct{ *fakeStore }

func (noPlainStore) UnprivilegedToken(context.Context) (string, error) {
	return "", errors.Join(ErrNoIdentityProvider, errors.New("sign in as smoke-norole: status 401"))
}
