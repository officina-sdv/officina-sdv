// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package firstadmin is the conformance scenario conf.first-admin: the first
// administrator signs in with the one-time password from the hand-over file,
// as the deployment guide shows; a password change is forced; the one-time
// password is refused afterwards; and the new password works with single
// sign-on.
package firstadmin

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.first-admin"

// Check is the registration of conf.first-admin.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// ErrUnavailable marks a part that cannot run on this lab yet.
var ErrUnavailable = errors.New("not available on this lab")

// SignIn is the outcome of one sign-in to realm officina.
type SignIn struct {
	Accepted bool
	// PasswordChangeForced is true when the identity provider demanded a new
	// password before anything else.
	PasswordChangeForced bool
}

// Source drives the lab.
type Source interface {
	// OneTimePassword reads the first administrator's one-time password from
	// the hand-over file, and the user name.
	OneTimePassword(ctx context.Context) (username, password string, err error)
	SignIn(ctx context.Context, username, password string) (SignIn, error)
	// ChangePassword completes the forced change after a sign-in with the
	// one-time password.
	ChangePassword(ctx context.Context, username, oldPassword, newPassword string) error
	// SingleSignOn signs in to a platform tool with the new password and
	// reports whether a second tool needed no further credentials.
	SingleSignOn(ctx context.Context, username, password string) (bool, error)
}

var newSource = func(_ context.Context, env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(ctx, env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src)
}

func newPassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Evaluate runs the scenario and applies the pass rules. No password
// appears in the report.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	d := map[string]any{}
	fail := func(err error) (checks.Report, error) {
		if errors.Is(err, ErrUnavailable) {
			p.Addf("%v", err)
			return p.Report(d), nil
		}
		return checks.Report{}, err
	}
	user, otp, err := src.OneTimePassword(ctx)
	if err != nil {
		return fail(err)
	}
	first, err := src.SignIn(ctx, user, otp)
	if err != nil {
		return fail(err)
	}
	d["oneTimeAccepted"], d["changeForced"] = first.Accepted, first.PasswordChangeForced
	if !first.Accepted || !first.PasswordChangeForced {
		p.Addf("sign-in with the one-time password: accepted %t, password change forced %t", first.Accepted, first.PasswordChangeForced)
		return p.Report(d), nil
	}
	pw, err := newPassword()
	if err != nil {
		return checks.Report{}, err
	}
	if err := src.ChangePassword(ctx, user, otp, pw); err != nil {
		return fail(err)
	}
	again, err := src.SignIn(ctx, user, otp)
	if err != nil {
		return fail(err)
	}
	d["oneTimeRefusedAfterwards"] = !again.Accepted
	if again.Accepted {
		p.Addf("the one-time password was accepted after the change")
	}
	after, err := src.SignIn(ctx, user, pw)
	if err != nil {
		return fail(err)
	}
	sso, err := src.SingleSignOn(ctx, user, pw)
	if err != nil {
		return fail(err)
	}
	d["newPasswordAccepted"], d["singleSignOn"] = after.Accepted && !after.PasswordChangeForced, sso
	if !after.Accepted || after.PasswordChangeForced || !sso {
		p.Addf("new password: accepted %t, change forced again %t, single sign-on %t", after.Accepted, after.PasswordChangeForced, sso)
	}
	return p.Report(d), nil
}

// LabSource drives a lab. The first administrator is created with single
// sign-on; until then OneTimePassword reports ErrUnavailable.
type LabSource struct {
	Lab *confkit.Lab
}

func needs(what string) error { return fmt.Errorf("%w: needs %s", ErrUnavailable, what) }

// OneTimePassword implements Source.
func (s *LabSource) OneTimePassword(context.Context) (string, string, error) {
	return "", "", needs("the first administrator's one-time password in the hand-over file")
}

// SignIn implements Source.
func (s *LabSource) SignIn(context.Context, string, string) (SignIn, error) {
	return SignIn{}, needs("realm officina")
}

// ChangePassword implements Source.
func (s *LabSource) ChangePassword(context.Context, string, string, string) error {
	return needs("realm officina")
}

// SingleSignOn implements Source.
func (s *LabSource) SingleSignOn(context.Context, string, string) (bool, error) {
	return false, needs("single sign-on of the platform tools")
}
