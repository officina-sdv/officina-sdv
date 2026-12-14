// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package sts is the smoke check smoke.sts: every object store role is
// reachable only through short-lived web-identity credentials, allows what
// it should and refuses the rest, and the only static keys belong to the two
// static users and to the one named exception, the object store operator's
// own admin-ops user.
package sts

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the check.
const Name = "smoke.sts"

// Check is the registration of smoke.sts.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

// OptionConformanceEnabled marks a test lab, where conformance-writer exists.
const OptionConformanceEnabled = "conformance-enabled"

// AuditorRole is the role assumed with an identity-provider token.
const AuditorRole = "auditor-read"

// StaticKeyUsers are the only platform users allowed to hold keys.
var StaticKeyUsers = []string{"officina-audit-collector", "officina-rgw-admin"}

// StaticKeyException is an object store user outside the platform that may
// hold a static key, with the reason; HoldsKey tells whether it does now.
type StaticKeyException struct {
	User     string `json:"user"`
	Reason   string `json:"reason"`
	HoldsKey bool   `json:"holdsKey"`
}

// staticKeyExceptions are the only exceptions, by exact name.
var staticKeyExceptions = []StaticKeyException{{
	User: "rgw-admin-ops-user",
	Reason: "the object store operator's own admin-ops user, created and kept by the operator; " +
		"its key is not rotated; risk accepted for this release",
}}

// The stable smoke users whose tokens probe the auditor role and, on a test
// lab, the deployer's evidence roles.
const (
	SmokeAuditorUser = "smoke-officina-auditor"
	SmokeNoRoleUser  = "smoke-norole"
	SmokeAdminUser   = "smoke-officina-admin"
)

// The identity-provider clients of the deployer and of the conformance
// runner, and the deployer's roles that accept only the deployer's.
const (
	DeployerClient    = "officina-bootloader"
	ConformanceClient = "officina-conformance"
)

// DeployerClientRoles are the deployer's evidence roles, which on a test
// lab accept identity-provider tokens of the deployer's client only.
var DeployerClientRoles = []string{"evidence-writer", "export-reader"}

// OperatorToken returns the signed-in operator's token of the run; the
// deployer sets it for its in-process suite, the conformance runner has
// none (nil).
var OperatorToken func(ctx context.Context) (string, error)

// ClientProbe is one assumption of a deployer evidence role with an
// identity-provider token, with what it must give.
type ClientProbe struct {
	Role    string              `json:"role"`
	User    string              `json:"user"`
	Client  string              `json:"client"`
	Want    string              `json:"want"`
	Assumed bool                `json:"assumed"`
	Token   *labkit.TokenClaims `json:"token,omitempty"`
	Refusal string              `json:"refusal,omitempty"`
	NotRun  string              `json:"notRun,omitempty"`
}

// SmokeTokens signs the stable smoke users in (the conformance Secret and
// labkit.SmokeAdmin on a test lab).
type SmokeTokens interface {
	Credentials(ctx context.Context) (map[string]string, error)
	Token(ctx context.Context, username, password string) (string, error)
}

// Call is one object store request.
type Call struct {
	Method string `json:"method"`
	Bucket string `json:"bucket"`
	Key    string `json:"key,omitempty"`
	Query  string `json:"query,omitempty"`
}

func (c Call) String() string {
	s := c.Method + " " + c.Bucket + "/" + c.Key
	if c.Query != "" {
		s += "?" + c.Query
	}
	return s
}

// Probe is a role's allowed and forbidden call, with its session lifetime.
type Probe struct {
	Role      string
	Account   labkit.Account
	Lifetime  time.Duration
	Allowed   Call
	Forbidden Call
}

// Probes returns the probes of the workload roles of a run.
func Probes(runID string, conformance bool) []Probe {
	probe := "smoke/" + runID + "-sts"
	ps := []Probe{
		{Role: "argo-artifacts-rw", Lifetime: time.Hour, //nolint:misspell // fixed role name
			Allowed:   Call{Method: http.MethodPut, Bucket: labkit.ArtifactsBucket, Key: probe},
			Forbidden: Call{Method: http.MethodGet, Bucket: labkit.EvidenceBucket, Query: "list-type=2"}},
		{Role: "evidence-writer", Lifetime: time.Hour,
			Allowed:   Call{Method: http.MethodGet, Bucket: labkit.EvidenceBucket, Query: "list-type=2&prefix=records/"},
			Forbidden: Call{Method: http.MethodDelete, Bucket: labkit.EvidenceBucket, Key: probe}},
		{Role: "export-reader", Lifetime: time.Hour,
			Allowed:   Call{Method: http.MethodGet, Bucket: labkit.AuditBucket, Query: "versions="},
			Forbidden: Call{Method: http.MethodPut, Bucket: labkit.EvidenceBucket, Key: probe}},
		{Role: labkit.ProbeRole, Lifetime: labkit.ProbeSession,
			Allowed:   Call{Method: http.MethodGet, Bucket: labkit.EvidenceBucket, Query: "prefix=smoke/&versions="},
			Forbidden: Call{Method: http.MethodPut, Bucket: labkit.ArtifactsBucket, Key: probe}},
	}
	if conformance {
		ps = append(ps, Probe{Role: "conformance-writer", Lifetime: time.Hour,
			Allowed:   Call{Method: http.MethodGet, Bucket: labkit.EvidenceBucket, Query: "list-type=2&prefix=conformance/"},
			Forbidden: Call{Method: http.MethodGet, Bucket: labkit.EvidenceBucket, Query: "list-type=2&prefix=records/"}})
	}
	for i := range ps {
		ps[i].Account = labkit.RoleAccounts[ps[i].Role]
	}
	return ps
}

// AuditorProbe is the probe of the auditor role.
func AuditorProbe() Probe {
	return Probe{Role: AuditorRole, Lifetime: time.Hour,
		Allowed:   Call{Method: http.MethodGet, Bucket: labkit.AuditBucket, Query: "list-type=2"},
		Forbidden: Call{Method: http.MethodPut, Bucket: labkit.AuditBucket, Key: "audit/smoke-sts"}}
}

// WrongAccount is a service account no workload role trusts.
var WrongAccount = labkit.Account{Namespace: "officina-smoke", Name: "default"}

// Source performs the requests of the check.
type Source interface {
	// AccountToken returns a projected token of a service account with the
	// STS audience.
	AccountToken(ctx context.Context, a labkit.Account) (string, error)
	// AuditorToken returns the identity-provider token of the stable smoke
	// auditor, or an error wrapping ErrNoIdentityProvider without it.
	AuditorToken(ctx context.Context) (string, error)
	// UnprivilegedToken returns an identity-provider token of a user without
	// officina-auditor or officina-admin, or an error wrapping
	// ErrNoIdentityProvider without it.
	UnprivilegedToken(ctx context.Context) (string, error)
	// AdminToken returns the identity-provider token of the stable smoke
	// administrator, issued to the conformance runner's client, or an error
	// wrapping ErrNoIdentityProvider without it.
	AdminToken(ctx context.Context) (string, error)
	// OperatorToken returns the signed-in operator's token of a run inside
	// the deployer, issued to the deployer's client; "" without error when
	// the run has no operator (the conformance runner's).
	OperatorToken(ctx context.Context) (string, error)
	Assume(ctx context.Context, role, token string, lifetime time.Duration) (labkit.Credentials, error)
	// Do sends one call with the credentials; a refusal is an *labkit.S3Error.
	Do(ctx context.Context, creds labkit.Credentials, c Call) error
	// KeyUsers lists the object store users that hold access keys.
	KeyUsers(ctx context.Context) ([]string, error)
	// Issuer summarises the service-account issuer (discovery document, key
	// set, registered CA thumbprints), for the record only.
	Issuer(ctx context.Context) (labkit.IssuerInfo, error)
	Now() time.Time
}

// ErrNoIdentityProvider reports that the identity provider is not installed.
var ErrNoIdentityProvider = errors.New("the identity provider is not available")

var newSource = func(ctx context.Context, env *checks.Env) (Source, error) {
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	endpoint := labkit.S3Endpoint(env)
	if endpoint == "" {
		return nil, checks.Unreachable("object store", errors.New("no object store endpoint for this run"))
	}
	src := &LabSource{Kube: k, Endpoint: endpoint, HTTP: env.HTTPClient()}
	// The stable smoke users exist on test labs only; without them the
	// auditor part fails and names why.
	if admin, err := labkit.NewSmokeAdmin(ctx, env, k); err != nil {
		src.SmokeErr = err
	} else {
		src.Smoke = smokeAccounts{kube: k, admin: admin}
	}
	return src, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(ctx, env)
	if err != nil {
		return checks.Report{}, err
	}
	// The small profile exists only on test labs, which enable conformance.
	conformance := env.Option(OptionConformanceEnabled) == "true" || env.Lab.Profile == "small"
	return Evaluate(ctx, src, env.RunID, conformance)
}

// RoleResult is the result of one role, with what was asked: the request's
// non-secret parameters, the token's non-secret claims, and the refusal.
type RoleResult struct {
	Role             string              `json:"role"`
	Assumed          bool                `json:"assumed"`
	Allowed          bool                `json:"allowed"`
	Forbidden        bool                `json:"forbidden"`
	ExpiresInSeconds int                 `json:"expiresInSeconds"`
	Request          labkit.STSRequest   `json:"request"`
	Token            *labkit.TokenClaims `json:"token,omitempty"`
	Refusal          string              `json:"refusal,omitempty"`
}

func refused(err error) bool {
	e, ok := labkit.Refused(err)
	return ok && (e.Status == http.StatusForbidden || e.Status == http.StatusUnauthorized)
}

func probeRole(ctx context.Context, src Source, pr Probe, token string, issuer labkit.IssuerInfo, p *labkit.Problems) (RoleResult, error) {
	r := RoleResult{Role: pr.Role, Request: labkit.NewSTSRequest(pr.Role, pr.Lifetime)}
	if c, err := labkit.TokenClaimsOf(token); err == nil {
		c.KeyPublished = issuer.Publishes(c.KeyID)
		r.Token = c
	}
	creds, err := src.Assume(ctx, pr.Role, token, pr.Lifetime)
	if err != nil {
		if _, ok := labkit.Refused(err); !ok {
			return r, err
		}
		r.Refusal = err.Error()
		p.Addf("role %s: assume refused: %v", pr.Role, err)
		return r, nil
	}
	r.Assumed = true
	r.ExpiresInSeconds = int(creds.Expiration.Sub(src.Now()).Seconds())
	// The expiry is held against the lifetime requested for this role, so
	// that a gateway that ignores a short session is found.
	if limit := int(pr.Lifetime.Seconds()); r.ExpiresInSeconds > limit || r.ExpiresInSeconds <= 0 {
		p.Addf("role %s: credentials expire in %d s, want within %d s", pr.Role, r.ExpiresInSeconds, limit)
	}
	if err := src.Do(ctx, creds, pr.Allowed); err == nil {
		r.Allowed = true
	} else if _, ok := labkit.Refused(err); ok {
		p.Addf("role %s: allowed call %s refused: %v", pr.Role, pr.Allowed, err)
	} else {
		return r, err
	}
	if err := src.Do(ctx, creds, pr.Forbidden); refused(err) {
		r.Forbidden = true
	} else if err == nil {
		p.Addf("role %s: forbidden call %s succeeded", pr.Role, pr.Forbidden)
	} else if _, ok := labkit.Refused(err); ok {
		p.Addf("role %s: forbidden call %s failed with %v, want access denied", pr.Role, pr.Forbidden, err)
	} else {
		return r, err
	}
	return r, nil
}

// Evaluate probes every role and the static keys.
func Evaluate(ctx context.Context, src Source, runID string, conformance bool) (checks.Report, error) {
	var p labkit.Problems
	roles := []RoleResult{}
	// The issuer is recorded only, for a run whose roles are refused; a
	// failure to read it is kept in the record and judges nothing.
	issuer, err := src.Issuer(ctx)
	if err != nil {
		issuer = labkit.IssuerInfo{Keys: []labkit.JWK{}, CAThumbprints: []string{}, Error: err.Error()}
	}
	for _, pr := range Probes(runID, conformance) {
		token, err := src.AccountToken(ctx, pr.Account)
		if err != nil {
			return checks.Report{}, err
		}
		r, err := probeRole(ctx, src, pr, token, issuer, &p)
		if err != nil {
			return checks.Report{}, err
		}
		roles = append(roles, r)
	}

	// A token of a service account the role does not trust is refused.
	wrong, err := src.AccountToken(ctx, WrongAccount)
	if err != nil {
		return checks.Report{}, err
	}
	if _, err := src.Assume(ctx, "evidence-writer", wrong, time.Hour); err == nil {
		p.Addf("role evidence-writer accepted a token of %s", WrongAccount)
	} else if _, ok := labkit.Refused(err); !ok {
		return checks.Report{}, err
	}

	// The auditor role uses the identity provider.
	auditor := RoleResult{Role: AuditorRole}
	if token, err := src.AuditorToken(ctx); errors.Is(err, ErrNoIdentityProvider) {
		p.Addf("role %s: %v", AuditorRole, err)
	} else if err != nil {
		return checks.Report{}, err
	} else {
		if auditor, err = probeRole(ctx, src, AuditorProbe(), token, issuer, &p); err != nil {
			return checks.Report{}, err
		}
		if plain, err := src.UnprivilegedToken(ctx); errors.Is(err, ErrNoIdentityProvider) {
			p.Addf("role %s: no token of a user without a platform role: %v", AuditorRole, err)
		} else if err != nil {
			return checks.Report{}, err
		} else if _, err := src.Assume(ctx, AuditorRole, plain, time.Hour); err == nil {
			p.Addf("role %s accepted a token without officina-auditor or officina-admin", AuditorRole)
		}
	}
	roles = append(roles, auditor)

	details := map[string]any{}
	if conformance {
		probes, err := deployerClient(ctx, src, &p)
		if err != nil {
			return checks.Report{}, err
		}
		details["deployerClient"] = probes
	}

	users, err := src.KeyUsers(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	sort.Strings(users)
	allowed := map[string]bool{}
	for _, u := range StaticKeyUsers {
		allowed[u] = true
	}
	exceptions := slices.Clone(staticKeyExceptions)
	for i := range exceptions {
		exceptions[i].HoldsKey = slices.Contains(users, exceptions[i].User)
		allowed[exceptions[i].User] = true
	}
	for _, u := range users {
		if !allowed[u] {
			p.Addf("object store user %s holds a static key", u)
		}
	}
	if users == nil {
		users = []string{}
	}
	details["roles"], details["staticKeyUsers"], details["staticKeyExceptions"], details["issuer"] = roles, users, exceptions, issuer
	return p.Report(details), nil
}

// deployerClient probes, on a test lab, that the deployer's evidence roles
// refuse a token of the stable smoke administrator issued to the
// conformance runner's client and accept the signed-in operator's token
// issued to the deployer's client. Only the assumption is tried.
func deployerClient(ctx context.Context, src Source, p *labkit.Problems) ([]ClientProbe, error) {
	out := []ClientProbe{}
	admin, adminErr := src.AdminToken(ctx)
	if adminErr != nil && !errors.Is(adminErr, ErrNoIdentityProvider) {
		return nil, adminErr
	}
	operator, operatorErr := src.OperatorToken(ctx)
	for _, role := range DeployerClientRoles {
		a := ClientProbe{Role: role, User: SmokeAdminUser, Client: ConformanceClient, Want: "refused"}
		if adminErr != nil {
			a.NotRun = adminErr.Error()
			p.Addf("role %s: no token of %s: %v", role, SmokeAdminUser, adminErr)
		} else if err := assumeOnly(ctx, src, role, admin, &a); err != nil {
			return nil, err
		} else if a.Assumed {
			p.Addf("role %s accepted a token of %s issued to %s", role, SmokeAdminUser, ConformanceClient)
		}
		o := ClientProbe{Role: role, User: "the signed-in operator", Client: DeployerClient, Want: "assumed"}
		switch {
		case operatorErr != nil:
			o.NotRun = operatorErr.Error()
			p.Addf("role %s: no token of the signed-in operator: %v", role, operatorErr)
		case operator == "":
			o.NotRun = "no signed-in operator in this run"
		default:
			if err := assumeOnly(ctx, src, role, operator, &o); err != nil {
				return nil, err
			}
			if !o.Assumed {
				p.Addf("role %s: the signed-in operator's token was refused: %s", role, o.Refusal)
			}
		}
		out = append(out, a, o)
	}
	return out, nil
}

// assumeOnly assumes a role with a token and records the outcome; an error
// other than a refusal is returned.
func assumeOnly(ctx context.Context, src Source, role, token string, c *ClientProbe) error {
	if claims, err := labkit.TokenClaimsOf(token); err == nil {
		c.Token = claims
	}
	_, err := src.Assume(ctx, role, token, time.Hour)
	if err == nil {
		c.Assumed = true
		return nil
	}
	if _, ok := labkit.Refused(err); !ok {
		return err
	}
	c.Refusal = err.Error()
	return nil
}

// LabSource performs the check's requests against the lab.
type LabSource struct {
	Kube     *labkit.Kube
	Endpoint string
	HTTP     *http.Client
	// Smoke signs the stable smoke users in; nil on a lab without them,
	// with SmokeErr saying why.
	Smoke    SmokeTokens
	SmokeErr error
}

// smokeAccounts reads the stable smoke users' passwords from the
// conformance namespace and signs them in with the runner's client.
type smokeAccounts struct {
	kube  *labkit.Kube
	admin *labkit.SmokeAdmin
}

func (a smokeAccounts) Credentials(ctx context.Context) (map[string]string, error) {
	return labkit.SmokeCredentials(ctx, a.kube)
}

func (a smokeAccounts) Token(ctx context.Context, username, password string) (string, error) {
	return a.admin.Token(ctx, username, password)
}

// AccountToken requests a projected token for a service account.
func (s *LabSource) AccountToken(ctx context.Context, a labkit.Account) (string, error) {
	return labkit.ServiceAccountToken(ctx, s.Kube, a, labkit.STSAudience, 10*time.Minute)
}

// AuditorToken signs the stable smoke auditor in.
func (s *LabSource) AuditorToken(ctx context.Context) (string, error) {
	return s.smokeToken(ctx, SmokeAuditorUser)
}

// UnprivilegedToken signs the stable smoke user without a platform role in.
func (s *LabSource) UnprivilegedToken(ctx context.Context) (string, error) {
	return s.smokeToken(ctx, SmokeNoRoleUser)
}

// AdminToken signs the stable smoke administrator in.
func (s *LabSource) AdminToken(ctx context.Context) (string, error) {
	return s.smokeToken(ctx, SmokeAdminUser)
}

// OperatorToken returns the run's signed-in operator's token, when the
// deployer runs the suite.
func (s *LabSource) OperatorToken(ctx context.Context) (string, error) {
	if OperatorToken == nil {
		return "", nil
	}
	tok, err := OperatorToken(ctx)
	if err == nil && tok == "" {
		err = errors.New("the deployer has no token of a signed-in operator in this run")
	}
	return tok, err
}

// smokeToken signs a stable smoke user in with the conformance runner's
// client; every reason it cannot wraps ErrNoIdentityProvider, so that the
// auditor part fails and names it.
func (s *LabSource) smokeToken(ctx context.Context, user string) (string, error) {
	if s.Smoke == nil {
		if s.SmokeErr != nil {
			return "", fmt.Errorf("%w: the stable smoke users of a test lab: %w", ErrNoIdentityProvider, s.SmokeErr)
		}
		return "", fmt.Errorf("%w: needs the stable smoke users of a test lab", ErrNoIdentityProvider)
	}
	creds, err := s.Smoke.Credentials(ctx)
	if err != nil {
		return "", fmt.Errorf("%w: smoke-users credentials: %w", ErrNoIdentityProvider, err)
	}
	pw, ok := creds[user]
	if !ok {
		return "", fmt.Errorf("%w: no stable smoke user %s", ErrNoIdentityProvider, user)
	}
	tok, err := s.Smoke.Token(ctx, user, pw)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrNoIdentityProvider, err)
	}
	return tok, nil
}

// Assume calls AssumeRoleWithWebIdentity.
func (s *LabSource) Assume(ctx context.Context, role, token string, lifetime time.Duration) (labkit.Credentials, error) {
	return labkit.AssumeRoleWithWebIdentity(ctx, s.HTTP, s.Endpoint, role, token, lifetime)
}

// Do sends one call with the credentials.
func (s *LabSource) Do(ctx context.Context, creds labkit.Credentials, c Call) error {
	client := &labkit.S3{Endpoint: s.Endpoint, Creds: creds, HTTP: s.HTTP}
	q, err := url.ParseQuery(c.Query)
	if err != nil {
		return err
	}
	var body []byte
	if c.Method == http.MethodPut {
		body = []byte("officina smoke.sts probe\n")
	}
	_, err = client.Do(ctx, c.Method, c.Bucket, c.Key, q, nil, body)
	if err == nil && c.Method == http.MethodPut && c.Bucket == labkit.ArtifactsBucket {
		_, _ = client.Delete(ctx, c.Bucket, c.Key, "", false)
	}
	return err
}

// KeyUsers lists the users with access keys through the object store's
// admin API, using the officina-rgw-admin key from its Rook secret.
func (s *LabSource) KeyUsers(ctx context.Context) ([]string, error) {
	admin, err := labkit.RGWAdmin(ctx, s.Kube, s.Endpoint, s.HTTP)
	if err != nil {
		return nil, fmt.Errorf("object store admin: %w", err)
	}
	return admin.UsersWithKeys(ctx)
}

// Issuer reads the service-account issuer's discovery document and key set
// from the API server without credentials, as the object store fetches
// them, and the cluster CA the storage job registers.
func (s *LabSource) Issuer(ctx context.Context) (labkit.IssuerInfo, error) {
	if s.Kube.REST == nil {
		return labkit.IssuerInfo{}, errors.New("no Kubernetes client configuration")
	}
	anon := rest.AnonymousClientConfig(s.Kube.REST)
	hc, err := rest.HTTPClientFor(anon)
	if err != nil {
		return labkit.IssuerInfo{}, err
	}
	get := func(p string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(anon.Host, "/")+p, nil)
		if err != nil {
			return nil, err
		}
		resp, err := hc.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GET %s: status %d", p, resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	}
	discovery, err := get("/.well-known/openid-configuration")
	if err != nil {
		return labkit.IssuerInfo{}, fmt.Errorf("issuer discovery document: %w", err)
	}
	jwks, err := get("/openid/v1/jwks")
	if err != nil {
		return labkit.IssuerInfo{}, fmt.Errorf("issuer key set: %w", err)
	}
	ca := ""
	if cm, err := s.Kube.Core.CoreV1().ConfigMaps("kube-system").Get(ctx, "kube-root-ca.crt", metav1.GetOptions{}); err == nil {
		ca = cm.Data["ca.crt"]
	}
	return labkit.ParseIssuer(discovery, jwks, ca), nil
}

// Now returns the current time.
func (s *LabSource) Now() time.Time { return time.Now() }
