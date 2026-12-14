// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// fakeSource is a lab where everything holds unless a test breaks it.
type fakeSource struct {
	tools   map[string]ToolResult
	console Console
	robots  []Robot
	ci      CIWebLogin
	outside bool
	// users are the stable smoke users; roles their tokens' realm roles.
	users     []Credential
	usersErr  error
	roles     map[string][]string
	signInErr map[string]error
	signedIn  []string
	toolErr   error
	firstArg  []bool
}

func goodTool(tool string) ToolResult {
	r := ToolResult{Tool: tool, SSORedirect: true, SessionReuse: true, LocalLoginRefused: true, NoRoleRefused: true,
		AdminProbe: AdminProbe{Object: "smoke-01m6run", Created: true, Deleted: true, ViewerRefused: true}}
	for _, role := range Roles {
		r.Roles = append(r.Roles, RoleResult{Role: role, Allowed: true, Forbidden: true})
	}
	return r
}

func newFake() *fakeSource {
	f := &fakeSource{tools: map[string]ToolResult{}, console: Console{true, true, true},
		robots:  []Robot{{Identity: "officina-ci", Pull: true, PushRefused: true, OutOfScopeRefused: true, SecretInSync: true, ValidDaysLeft: 6}},
		ci:      CIWebLogin{RefusedBy: append([]string{}, Tools...)},
		outside: true, roles: map[string][]string{}, signInErr: map[string]error{}}
	for _, t := range Tools {
		f.tools[t] = goodTool(t)
	}
	f.users = append(f.users, Credential{Role: "", Username: "smoke-norole", Password: "pw-norole"})
	f.roles["smoke-norole"] = []string{"offline_access"}
	for _, r := range PlatformRoles {
		f.users = append(f.users, Credential{Role: r, Username: "smoke-" + r, Password: "pw-" + r})
		f.roles["smoke-"+r] = []string{"offline_access", r}
	}
	return f
}

func (f *fakeSource) SmokeUsers(context.Context) ([]Credential, error) { return f.users, f.usersErr }
func (f *fakeSource) SignIn(_ context.Context, c Credential) ([]string, error) {
	f.signedIn = append(f.signedIn, c.Username)
	if err := f.signInErr[c.Username]; err != nil {
		return nil, err
	}
	if c.Password != "pw-"+strings.TrimPrefix(c.Username, "smoke-") {
		return nil, errors.New("401")
	}
	return f.roles[c.Username], nil
}
func (f *fakeSource) Tool(_ context.Context, tool, _ string, first bool) (ToolResult, error) {
	f.firstArg = append(f.firstArg, first)
	if f.toolErr != nil {
		return ToolResult{}, f.toolErr
	}
	return f.tools[tool], nil
}
func (f *fakeSource) KeycloakConsole(context.Context, string) (Console, error) { return f.console, nil }
func (f *fakeSource) CIRobots(context.Context) ([]Robot, error)                { return f.robots, nil }
func (f *fakeSource) CIWebLogin(context.Context, string) (CIWebLogin, error)   { return f.ci, nil }
func (f *fakeSource) HarborSignInRefusedOutside(context.Context) (bool, error) {
	return f.outside, nil
}

func evaluate(t *testing.T, f *fakeSource) checks.Report {
	t.Helper()
	rep, err := Evaluate(context.Background(), f, "01M6RUN")
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func observed(rep checks.Report, s string) bool {
	for _, o := range rep.Observations {
		if strings.Contains(o, s) {
			return true
		}
	}
	return false
}

func TestEverythingHoldsPasses(t *testing.T) {
	f := newFake()
	rep := evaluate(t, f)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	if len(f.firstArg) != len(Tools) || !f.firstArg[0] || f.firstArg[1] {
		t.Errorf("first-tool flags %v", f.firstArg)
	}
	for _, k := range []string{"smokeUsers", "tools", "keycloakConsole", "ciRobots", "ciWebLoginRefused"} {
		if _, ok := rep.Details[k]; !ok {
			t.Errorf("details lack %s", k)
		}
	}
	// Every stable smoke user signed in: one per platform role and the one
	// without a role.
	if len(f.signedIn) != len(PlatformRoles)+1 {
		t.Errorf("signed in as %v", f.signedIn)
	}
	users, _ := rep.Details["smokeUsers"].([]SignInResult)
	for _, u := range users {
		if !u.SignedIn || (u.Role != "" && !slices.Equal(u.PlatformRoles, []string{u.Role})) {
			t.Errorf("smoke user detail %+v", u)
		}
	}
}

// The check signs in as the stable smoke users and verifies their roles:
// each holds exactly its platform role, the user without a role none.
func TestSmokeUserRoles(t *testing.T) {
	for name, c := range map[string]struct {
		breakIt func(f *fakeSource)
		want    string
	}{
		"missing user": {func(f *fakeSource) {
			f.users = slices.DeleteFunc(f.users, func(c Credential) bool { return c.Role == "officina-viewer" })
		},
			"no smoke user for officina-viewer"},
		"extra role": {func(f *fakeSource) { f.roles["smoke-officina-viewer"] = []string{"officina-viewer", "officina-admin"} },
			"smoke-officina-viewer signed in with platform roles [officina-admin officina-viewer], want [officina-viewer]"},
		"role missing": {func(f *fakeSource) { f.roles["smoke-officina-ci"] = nil },
			"smoke-officina-ci signed in with platform roles [], want [officina-ci]"},
		"no-role user with a role": {func(f *fakeSource) { f.roles["smoke-norole"] = []string{"officina-developer"} },
			"smoke-norole signed in with platform roles [officina-developer], want []"},
		"sign-in refused": {func(f *fakeSource) { f.signInErr["smoke-officina-auditor"] = errors.New("status 401") },
			"smoke-officina-auditor: sign-in failed: status 401"},
	} {
		f := newFake()
		c.breakIt(f)
		rep := evaluate(t, f)
		if rep.Verdict != checks.Fail || !observed(rep, c.want) {
			t.Errorf("%s: verdict %s, observations %v; want fail with %q", name, rep.Verdict, rep.Observations, c.want)
		}
	}
	// Without the smoke users' credentials the part fails and says why.
	f := newFake()
	f.usersErr = needs("the smoke users' credentials")
	if rep := evaluate(t, f); rep.Verdict != checks.Fail || !observed(rep, "smoke users") || len(f.signedIn) != 0 {
		t.Errorf("no credentials: %s %v, signed in %v", rep.Verdict, rep.Observations, f.signedIn)
	}
}

func TestFailures(t *testing.T) {
	for name, c := range map[string]struct {
		breakIt func(f *fakeSource)
		want    string
	}{
		"no redirect":       {func(f *fakeSource) { r := f.tools["harbor"]; r.SSORedirect = false; f.tools["harbor"] = r }, "harbor: unauthenticated access"},
		"no session reuse":  {func(f *fakeSource) { r := f.tools["openbao"]; r.SessionReuse = false; f.tools["openbao"] = r }, "openbao: the single sign-on session"},
		"local login":       {func(f *fakeSource) { r := f.tools["argocd"]; r.LocalLoginRefused = false; f.tools["argocd"] = r }, "argocd: a local login"},
		"no-role accepted":  {func(f *fakeSource) { r := f.tools["argocd"]; r.NoRoleRefused = false; f.tools["argocd"] = r }, "without a platform role"},
		"forbidden allowed": {func(f *fakeSource) { r := f.tools["harbor"]; r.Roles[5].Forbidden = false; f.tools["harbor"] = r }, "forbidden action of officina-viewer"},
		"role not probed":   {func(f *fakeSource) { r := f.tools["harbor"]; r.Roles = r.Roles[:6]; f.tools["harbor"] = r }, "officina-auditor was not probed"},
		"admin not deleted": {func(f *fakeSource) {
			r := f.tools["argo-workflows"]
			r.AdminProbe.Deleted = false
			f.tools["argo-workflows"] = r
		}, "administration probe"},
		"console master": {func(f *fakeSource) { f.console.MasterRefused = false }, "realm master false"},
		"robot push":     {func(f *fakeSource) { f.robots[0].PushRefused = false }, "CI robot officina-ci"},
		"robot expiring": {func(f *fakeSource) { f.robots[0].ValidDaysLeft = 3 }, "3 days left"},
		"ci web login":   {func(f *fakeSource) { f.ci.RefusedBy = f.ci.RefusedBy[1:] }, "argocd accepted the web login"},
		"ci OIDC user":   {func(f *fakeSource) { f.ci.HarborOIDCUser = true }, "OIDC user"},
		"harbor sign-in": {func(f *fakeSource) { f.outside = false }, "reachable from outside"},
	} {
		f := newFake()
		c.breakIt(f)
		rep := evaluate(t, f)
		if rep.Verdict != checks.Fail || !observed(rep, c.want) {
			t.Errorf("%s: verdict %s, observations %v; want fail with %q", name, rep.Verdict, rep.Observations, c.want)
		}
	}
}

// A lab without single sign-on yet fails, and the users are still removed.
func TestUnavailablePartsFail(t *testing.T) {
	f := newFake()
	f.toolErr = needs("single sign-on of the tool")
	rep := evaluate(t, f)
	if rep.Verdict != checks.Fail || !observed(rep, "single sign-on") {
		t.Fatalf("verdict %s, %v", rep.Verdict, rep.Observations)
	}
	f.toolErr = errors.New("connection reset")
	if _, err := Evaluate(context.Background(), f, "01M6RUN"); err == nil {
		t.Error("an unexpected error was not returned")
	}
}

func TestLabSourceReportsMissingSSO(t *testing.T) {
	s, err := NewLabSource(context.Background(), &checks.Env{Lab: checks.Lab{DNSZone: "lab1.example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Evaluate(context.Background(), s, "01M6RUN")
	if err != nil || rep.Verdict != checks.Fail || !observed(rep, "smoke users") {
		t.Fatalf("verdict %s, %v, %v", rep.Verdict, rep.Observations, err)
	}
	if _, err := NewLabSource(context.Background(), &checks.Env{}); err == nil {
		t.Error("a run without a lab was accepted")
	}
}

func TestHarborSignInProbe(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		want   bool
	}{"refused": {http.StatusForbidden, true}, "served": {http.StatusOK, false}} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(c.status) }))
		s := &LabSource{Zone: "lab1.example.org", HTTP: srv.Client()}
		s.HTTP.Transport = rewrite{srv.URL, srv.Client().Transport}
		got, err := s.HarborSignInRefusedOutside(context.Background())
		srv.Close()
		if err != nil || got != c.want {
			t.Errorf("%s: refused %v, err %v", name, got, err)
		}
	}
}

// rewrite sends every request to the test server.
type rewrite struct {
	target string
	next   http.RoundTripper
}

func (r rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	u := *req.URL
	host := strings.TrimPrefix(r.target, "https://")
	u.Host = host
	req2 := req.Clone(req.Context())
	req2.URL = &u
	req2.Host = host
	return r.next.RoundTrip(req2)
}
