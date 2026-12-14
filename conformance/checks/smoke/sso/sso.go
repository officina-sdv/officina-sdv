// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package sso is the smoke check smoke.sso: every web tool signs users in
// only through the identity provider, with single sign-on across tools; each
// platform role may do what its row of the permission table allows and
// nothing else; the administrator can administer every tool; the CI robot
// pulls only what it may; and every local login is refused except the two
// break-glass accounts.
package sso

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the check.
const Name = "smoke.sso"

// Check is the registration of smoke.sso.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

// The web tools, in the order the check signs in to them.
var Tools = []string{"argocd", "argo-workflows", "harbor", "openbao"}

// Roles are the interactive platform roles probed on the tools;
// officina-ci is probed separately, as it has no interactive client.
var Roles = []string{
	"officina-admin", "officina-tenant-admin", "officina-integrator", "officina-developer",
	"officina-sim-engineer", "officina-viewer", "officina-auditor",
}

// PlatformRoles are every platform role; each has a stable smoke user.
var PlatformRoles = append(slices.Clone(Roles), "officina-ci")

// NoRoleUser is the stable smoke user without a platform role.
const NoRoleUser = "smoke-norole"

// Parts of the check that a release may not deliver
// (labkit.NotDeliveredParts): the single sign-on of each tool is
// PartToolSSO followed by the tool's name. PartHarborOutside is skipped only
// while Harbor's single sign-on is not delivered too.
const (
	PartToolSSO       = "single sign-on of "
	PartConsole       = "identity provider console administration mapping"
	PartRobots        = "CI robot accounts"
	PartCIWebLogin    = "web login of smoke-officina-ci on the tools"
	PartHarborOutside = "Harbor's local sign-in refused from outside the cluster"
)

// SignInResult is the outcome of one stable smoke user's sign-in.
type SignInResult struct {
	// Role is the user's platform role, empty for the user without one.
	Role     string `json:"role"`
	Username string `json:"username"`
	SignedIn bool   `json:"signedIn"`
	// PlatformRoles are the platform roles of the user's token.
	PlatformRoles []string `json:"platformRoles"`
}

// MinRobotValidDays is the least validity a delivered robot secret must have left.
const MinRobotValidDays = 3

// ErrUnavailable marks a part that cannot run on this lab yet; the part fails.
var ErrUnavailable = errors.New("not available on this lab")

// RoleResult is the outcome of one role's probes on one tool.
type RoleResult struct {
	Role string `json:"role"`
	// Allowed is true when the allowed action succeeded (or the role has none).
	Allowed bool `json:"allowed"`
	// Forbidden is true when the forbidden action was refused.
	Forbidden bool `json:"forbidden"`
}

// AdminProbe is the create-and-delete pair of the administrator on one tool.
type AdminProbe struct {
	Object        string `json:"object"`
	Created       bool   `json:"created"`
	Deleted       bool   `json:"deleted"`
	ViewerRefused bool   `json:"viewerRefused"`
}

// ToolResult is the outcome of one web tool.
type ToolResult struct {
	Tool              string       `json:"tool"`
	SSORedirect       bool         `json:"ssoRedirect"`
	SessionReuse      bool         `json:"sessionReuse"`
	LocalLoginRefused bool         `json:"localLoginRefused"`
	NoRoleRefused     bool         `json:"-"`
	Roles             []RoleResult `json:"roles"`
	AdminProbe        AdminProbe   `json:"adminProbe"`
}

// Console is the outcome of the identity provider's console probes.
type Console struct {
	AdminAllowed  bool `json:"adminAllowed"`
	ViewerRefused bool `json:"viewerRefused"`
	MasterRefused bool `json:"masterRefused"`
}

// Robot is the outcome of one CI identity's robot account.
type Robot struct {
	Identity          string `json:"identity"`
	Pull              bool   `json:"pull"`
	PushRefused       bool   `json:"pushRefused"`
	OutOfScopeRefused bool   `json:"outOfScopeRefused"`
	SecretInSync      bool   `json:"secretInSync"`
	ValidDaysLeft     int    `json:"validDaysLeft"`
}

// CIWebLogin is the outcome of the officina-ci smoke user's web logins.
type CIWebLogin struct {
	// RefusedBy lists the tools that refused the login.
	RefusedBy []string
	// HarborOIDCUser is true when Harbor created an OIDC user for it.
	HarborOIDCUser bool
}

// Source runs the probes on a lab.
type Source interface {
	// SmokeUsers are the stable smoke users the handshake created on the
	// lab, smoke-<role> for every platform role and smoke-norole, with their
	// credentials. The check never creates or changes a user.
	SmokeUsers(ctx context.Context) ([]Credential, error)
	// SignIn signs in as a smoke user and returns the realm roles of its
	// token.
	SignIn(ctx context.Context, c Credential) ([]string, error)
	// Tool signs in to one tool through the browser flow and runs the
	// probes of the permission table and the administration probe.
	Tool(ctx context.Context, tool, runID string, first bool) (ToolResult, error)
	KeycloakConsole(ctx context.Context, runID string) (Console, error)
	CIRobots(ctx context.Context) ([]Robot, error)
	CIWebLogin(ctx context.Context, runID string) (CIWebLogin, error)
	// HarborSignInRefusedOutside reports whether Harbor's local sign-in
	// paths are refused for a client outside the cluster.
	HarborSignInRefusedOutside(ctx context.Context) (bool, error)
}

var newSource = func(ctx context.Context, env *checks.Env) (Source, error) { return NewLabSource(ctx, env) }

// Credential is a smoke user and its platform role (empty for the user
// without one), kept in memory only.
type Credential struct {
	Role, Username, Password string
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(ctx, env)
	if err != nil {
		return checks.Report{}, err
	}
	return EvaluateIn(ctx, src, env.RunID, env.Share)
}

func unavailable(p *labkit.Problems, part string, err error) bool {
	if errors.Is(err, ErrUnavailable) {
		p.Addf("%s: %v", part, err)
		return true
	}
	return false
}

// Evaluate runs every probe and applies the pass rules, without a run share.
func Evaluate(ctx context.Context, src Source, runID string) (checks.Report, error) {
	return EvaluateIn(ctx, src, runID, nil)
}

// EvaluateIn runs every probe and applies the pass rules. It signs in as
// each stable smoke user and verifies that its token holds exactly its
// platform role (none for smoke-norole); later checks of the run get the
// users' names and passwords through the run share.
func EvaluateIn(ctx context.Context, src Source, runID string, share *checks.Share) (checks.Report, error) {
	var p labkit.Problems
	// The parts this release does not deliver are named, not probed
	// (labkit.NotDeliveredParts).
	var skipped labkit.Undelivered
	signIns := []SignInResult{}
	tools := []ToolResult{}
	var console Console
	robots := []Robot{}
	ciRefused := []string{}
	details := func() map[string]any {
		return map[string]any{"smokeUsers": signIns, "tools": tools, "keycloakConsole": console, "ciRobots": robots, "ciWebLoginRefused": ciRefused}
	}
	users, err := src.SmokeUsers(ctx)
	if err != nil {
		if !unavailable(&p, "smoke users", err) {
			return checks.Report{}, err
		}
		return p.Report(details()), nil
	}
	byRole := map[string]Credential{}
	for _, c := range users {
		byRole[c.Role] = c
	}
	for _, role := range append([]string{""}, PlatformRoles...) {
		c, ok := byRole[role]
		if !ok {
			if role == "" {
				role = "no platform role"
			}
			p.Addf("no smoke user for %s", role)
			continue
		}
		r := SignInResult{Role: role, Username: c.Username, PlatformRoles: []string{}}
		got, err := src.SignIn(ctx, c)
		if err != nil {
			p.Addf("%s: sign-in failed: %v", c.Username, err)
			signIns = append(signIns, r)
			continue
		}
		r.SignedIn = true
		for _, g := range got {
			if slices.Contains(PlatformRoles, g) {
				r.PlatformRoles = append(r.PlatformRoles, g)
			}
		}
		slices.Sort(r.PlatformRoles)
		want := []string{}
		if role != "" {
			want = []string{role}
		}
		if !slices.Equal(r.PlatformRoles, want) {
			p.Addf("%s signed in with platform roles %v, want %v", c.Username, r.PlatformRoles, want)
		}
		signIns = append(signIns, r)
		if slices.Contains(Roles, role) {
			share.Put(checks.ShareSmokeUsername(role), []byte(c.Username))
			share.Put(checks.ShareSmokePassword(role), []byte(c.Password))
		}
	}

	// The first tool probed has no single sign-on session to reuse.
	first := true
	for _, tool := range Tools {
		if skipped.Skip(Name, PartToolSSO+tool) {
			continue
		}
		r, err := src.Tool(ctx, tool, runID, first)
		if unavailable(&p, tool, err) {
			tools = append(tools, ToolResult{Tool: tool})
			first = false
			continue
		}
		if err != nil {
			return checks.Report{}, err
		}
		r.Tool = tool
		tools = append(tools, r)
		evaluateTool(&p, r, first)
		first = false
	}

	if !skipped.Skip(Name, PartConsole) {
		switch c, err := src.KeycloakConsole(ctx, runID); {
		case unavailable(&p, "identity provider console", err):
		case err != nil:
			return checks.Report{}, err
		default:
			console = c
			if !c.AdminAllowed || !c.ViewerRefused || !c.MasterRefused {
				p.Addf("identity provider console: admin lists realm officina %t, viewer refused %t, admin refused on realm master %t",
					c.AdminAllowed, c.ViewerRefused, c.MasterRefused)
			}
		}
	}

	if !skipped.Skip(Name, PartRobots) {
		switch rs, err := src.CIRobots(ctx); {
		case unavailable(&p, "CI robot accounts", err):
		case err != nil:
			return checks.Report{}, err
		default:
			robots = rs
			if len(rs) == 0 {
				p.Addf("no CI robot account was probed")
			}
			for _, r := range rs {
				if !r.Pull || !r.PushRefused || !r.OutOfScopeRefused || !r.SecretInSync || r.ValidDaysLeft <= MinRobotValidDays {
					p.Addf("CI robot %s: pull %t, push refused %t, out-of-scope pull refused %t, secret in sync %t, %d days left (want more than %d)",
						r.Identity, r.Pull, r.PushRefused, r.OutOfScopeRefused, r.SecretInSync, r.ValidDaysLeft, MinRobotValidDays)
				}
			}
		}
	}

	if !skipped.Skip(Name, PartCIWebLogin) {
		switch w, err := src.CIWebLogin(ctx, runID); {
		case unavailable(&p, "officina-ci web login", err):
		case err != nil:
			return checks.Report{}, err
		default:
			ciRefused = w.RefusedBy
			for _, tool := range Tools {
				if !contains(w.RefusedBy, tool) {
					p.Addf("%s accepted the web login of smoke-officina-ci", tool)
				}
			}
			if w.HarborOIDCUser {
				p.Addf("Harbor created an OIDC user for smoke-officina-ci")
			}
		}
	}

	// Without Harbor's single sign-on, the deployer and the administrators
	// sign in to Harbor locally: its local sign-in is required to be refused
	// from outside only once Harbor's single sign-on is delivered.
	if labkit.NotDelivered(Name, PartToolSSO+"harbor") && skipped.Skip(Name, PartHarborOutside) {
		return skipped.Report(p, details()), nil
	}
	switch refused, err := src.HarborSignInRefusedOutside(ctx); {
	case unavailable(&p, "Harbor local sign-in from outside", err):
	case err != nil:
		return checks.Report{}, err
	case !refused:
		p.Addf("Harbor's local sign-in is reachable from outside the cluster")
	}
	return skipped.Report(p, details()), nil
}

func evaluateTool(p *labkit.Problems, r ToolResult, first bool) {
	if !r.SSORedirect {
		p.Addf("%s: unauthenticated access does not redirect to the identity provider", r.Tool)
	}
	if !first && !r.SessionReuse {
		p.Addf("%s: the single sign-on session of the first tool was not reused", r.Tool)
	}
	if !r.LocalLoginRefused {
		p.Addf("%s: a local login was accepted", r.Tool)
	}
	if !r.NoRoleRefused {
		p.Addf("%s: the user without a platform role was not refused", r.Tool)
	}
	seen := map[string]bool{}
	for _, rr := range r.Roles {
		seen[rr.Role] = true
		if !rr.Allowed {
			p.Addf("%s: the allowed action of %s failed", r.Tool, rr.Role)
		}
		if !rr.Forbidden {
			p.Addf("%s: the forbidden action of %s was not refused", r.Tool, rr.Role)
		}
	}
	for _, role := range Roles {
		if !seen[role] {
			p.Addf("%s: %s was not probed", r.Tool, role)
		}
	}
	a := r.AdminProbe
	if !a.Created || !a.Deleted || !a.ViewerRefused {
		p.Addf("%s: administration probe %s created %t, deleted %t, viewer refused %t", r.Tool, a.Object, a.Created, a.Deleted, a.ViewerRefused)
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// SmokeAccounts are the stable smoke users' credentials and their sign-in
// (the conformance Secret and labkit.SmokeAdmin on a lab).
type SmokeAccounts interface {
	Credentials(ctx context.Context) (map[string]string, error)
	SignIn(ctx context.Context, username, password string) ([]string, error)
}

// LabSource probes a running lab. The smoke users sign in through the
// runner's own identity-provider client, which exists only on labs with
// conformance.enabled; the probes that sign in through the tools' single
// sign-on report ErrUnavailable until they are implemented.
type LabSource struct {
	Zone string
	HTTP *http.Client
	// Accounts holds the smoke users' credentials; AccountsErr is why it is
	// missing.
	Accounts    SmokeAccounts
	AccountsErr error
}

// labAccounts reads the credentials from the conformance namespace and
// signs in with the runner's client.
type labAccounts struct {
	kube  *labkit.Kube
	admin *labkit.SmokeAdmin
}

func (a labAccounts) Credentials(ctx context.Context) (map[string]string, error) {
	return labkit.SmokeCredentials(ctx, a.kube)
}

func (a labAccounts) SignIn(ctx context.Context, username, password string) ([]string, error) {
	return a.admin.SignIn(ctx, username, password)
}

// NewLabSource connects to the lab of a run.
func NewLabSource(ctx context.Context, env *checks.Env) (*LabSource, error) {
	if env.Lab.DNSZone == "" {
		return nil, checks.Unreachable("lab", errors.New("no lab for this run"))
	}
	s := &LabSource{Zone: env.Lab.DNSZone, HTTP: env.HTTPClient()}
	k, err := labkit.NewKube(env)
	if err != nil {
		// Without the cluster the runner cannot read its credentials; the
		// smoke-user part fails and names why.
		s.AccountsErr = err
		return s, nil
	}
	admin, err := labkit.NewSmokeAdmin(ctx, env, k)
	switch {
	case errors.Is(err, labkit.ErrNeedsConformance):
		s.AccountsErr = err
	case err != nil:
		return nil, err
	default:
		s.Accounts = labAccounts{kube: k, admin: admin}
	}
	return s, nil
}

func needs(what string) error { return fmt.Errorf("%w: needs %s", ErrUnavailable, what) }

func (s *LabSource) accounts() (SmokeAccounts, error) {
	if s.Accounts != nil {
		return s.Accounts, nil
	}
	if s.AccountsErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, s.AccountsErr)
	}
	return nil, needs("the identity-provider credential for the smoke users")
}

// SmokeUsers implements Source: the stable smoke users of the platform
// roles and the one without a role; any other name is ignored.
func (s *LabSource) SmokeUsers(ctx context.Context) ([]Credential, error) {
	acc, err := s.accounts()
	if err != nil {
		return nil, err
	}
	creds, err := acc.Credentials(ctx)
	if err != nil {
		if errors.Is(err, labkit.ErrNeedsConformance) {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return nil, err
	}
	var out []Credential
	if pw, ok := creds[NoRoleUser]; ok {
		out = append(out, Credential{Username: NoRoleUser, Password: pw})
	}
	for _, r := range PlatformRoles {
		if pw, ok := creds["smoke-"+r]; ok {
			out = append(out, Credential{Role: r, Username: "smoke-" + r, Password: pw})
		}
	}
	return out, nil
}

// SignIn implements Source.
func (s *LabSource) SignIn(ctx context.Context, c Credential) ([]string, error) {
	acc, err := s.accounts()
	if err != nil {
		return nil, err
	}
	return acc.SignIn(ctx, c.Username, c.Password)
}

// Tool implements Source.
func (s *LabSource) Tool(context.Context, string, string, bool) (ToolResult, error) {
	return ToolResult{}, needs("single sign-on of the tool")
}

// KeycloakConsole implements Source.
func (s *LabSource) KeycloakConsole(context.Context, string) (Console, error) {
	return Console{}, needs("the console administration mapping of realm officina")
}

// CIRobots implements Source.
func (s *LabSource) CIRobots(context.Context) ([]Robot, error) {
	return nil, needs("the CI robot accounts and their delivered secrets")
}

// CIWebLogin implements Source.
func (s *LabSource) CIWebLogin(context.Context, string) (CIWebLogin, error) {
	return CIWebLogin{}, needs("the smoke user smoke-officina-ci")
}

// HarborSignInRefusedOutside requests Harbor's local sign-in paths from the
// runner, which is outside the cluster: both must be refused at the gateway.
func (s *LabSource) HarborSignInRefusedOutside(ctx context.Context) (bool, error) {
	base := "https://harbor." + s.Zone
	for _, c := range []struct{ method, path string }{{http.MethodGet, "/account/sign-in"}, {http.MethodPost, "/c/login"}} {
		status, _, err := labkit.HTTPStatus(ctx, s.HTTP, c.method, base+c.path)
		if err != nil {
			return false, err
		}
		if status != http.StatusForbidden && status != http.StatusNotFound {
			return false, nil
		}
	}
	return true, nil
}
