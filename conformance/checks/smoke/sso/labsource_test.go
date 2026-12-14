// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// fakeAccounts are the stable smoke users' credentials and their sign-ins.
type fakeAccounts struct {
	creds    map[string]string
	signedIn []string
}

func (f *fakeAccounts) Credentials(context.Context) (map[string]string, error) { return f.creds, nil }

func (f *fakeAccounts) SignIn(_ context.Context, username, password string) ([]string, error) {
	if f.creds[username] != password {
		return nil, errors.New("status 401")
	}
	f.signedIn = append(f.signedIn, username)
	return []string{strings.TrimPrefix(username, "smoke-")}, nil
}

// The lab source reads the stable smoke users the handshake created, one
// per platform role and one without a role, and maps each to its role; it
// creates no user.
func TestLabSourceSmokeUsers(t *testing.T) {
	creds := map[string]string{"smoke-norole": "pw-norole", "smoke-unrelated": "pw-x"}
	for _, r := range PlatformRoles {
		creds["smoke-"+r] = "pw-" + r
	}
	acc := &fakeAccounts{creds: creds}
	s := &LabSource{Zone: "lab1.example.org", Accounts: acc}
	users, err := s.SmokeUsers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, u := range users {
		if u.Password != creds[u.Username] {
			t.Errorf("%s: wrong password", u.Username)
		}
		got = append(got, u.Role+"="+u.Username)
	}
	want := []string{"=smoke-norole"}
	for _, r := range PlatformRoles {
		want = append(want, r+"=smoke-"+r)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("smoke users %v, want %v", got, want)
	}
	roles, err := s.SignIn(context.Background(), Credential{Role: "officina-viewer", Username: "smoke-officina-viewer", Password: "pw-officina-viewer"})
	if err != nil || !slices.Equal(roles, []string{"officina-viewer"}) {
		t.Errorf("sign-in: %v %v", roles, err)
	}
}

// Without conformance.enabled the runner holds no identity-provider
// credential: the part is unavailable and names the switch.
func TestLabSourceWithoutConformance(t *testing.T) {
	s := &LabSource{Zone: "lab1.example.org", AccountsErr: labkit.ErrNeedsConformance}
	_, err := s.SmokeUsers(context.Background())
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "conformance.enabled") {
		t.Fatalf("smoke users without conformance: %v", err)
	}
	if _, err := s.SignIn(context.Background(), Credential{Username: "smoke-norole"}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("sign-in without conformance: %v", err)
	}
}
