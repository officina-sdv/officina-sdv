// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package sts

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

var now = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

// fakeStore trusts each role's account, and grants each role its allowed
// call only.
type fakeStore struct {
	trust      map[string]labkit.Account // role -> trusted account
	allowExtra map[string]bool           // role -> forbidden call allowed too
	denyAllow  map[string]bool           // role -> allowed call denied
	lifetime   time.Duration
	auditor    bool
	users      []string
	// jwt makes the account tokens projected-token shaped; refuse refuses a
	// role with the given error.
	jwt    bool
	refuse map[string]error
	client deployerClientStore
}

func (f *fakeStore) tokenFor(a labkit.Account) string {
	if !f.jwt {
		return "sa:" + a.String()
	}
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	return enc(map[string]any{"alg": "RS256", "kid": "key-1"}) + "." + enc(map[string]any{
		"iss": "https://kubernetes.default.svc.cluster.local", "sub": "system:serviceaccount:" + a.Namespace + ":" + a.Name,
		"aud": []string{labkit.STSAudience}, "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
	}) + ".c2ln"
}

func (f *fakeStore) Issuer(context.Context) (labkit.IssuerInfo, error) {
	return labkit.IssuerInfo{Issuer: "https://kubernetes.default.svc.cluster.local", JWKSURI: "https://192.0.2.1:6443/openid/v1/jwks",
		Keys: []labkit.JWK{{KeyID: "key-1", KeyType: "RSA", ModulusExponent: true}}, CAThumbprints: []string{"aa11"}}, nil
}

func newStore() *fakeStore {
	trust := map[string]labkit.Account{}
	for r, a := range labkit.RoleAccounts {
		trust[r] = a
	}
	return &fakeStore{trust: trust, allowExtra: map[string]bool{}, denyAllow: map[string]bool{}, users: []string{"officina-audit-collector", "officina-rgw-admin"}}
}

func (f *fakeStore) AccountToken(_ context.Context, a labkit.Account) (string, error) {
	return f.tokenFor(a), nil
}

func (f *fakeStore) AuditorToken(context.Context) (string, error) {
	if !f.auditor {
		return "", ErrNoIdentityProvider
	}
	return "idp:auditor", nil
}

func (f *fakeStore) UnprivilegedToken(context.Context) (string, error) { return "idp:viewer", nil }

func (f *fakeStore) Assume(_ context.Context, role, token string, lifetime time.Duration) (labkit.Credentials, error) {
	if err := f.refuse[role]; err != nil {
		return labkit.Credentials{}, err
	}
	ok := token == f.tokenFor(f.trust[role]) || (role == AuditorRole && token == "idp:auditor") || f.acceptsDeployerClient(role, token)
	if !ok {
		return labkit.Credentials{}, &labkit.S3Error{Status: http.StatusForbidden, Code: "AccessDenied", Op: "assume " + role}
	}
	if f.lifetime != 0 {
		lifetime = f.lifetime
	}
	return labkit.Credentials{AccessKeyID: role, Expiration: now.Add(lifetime)}, nil
}

func (f *fakeStore) Do(_ context.Context, creds labkit.Credentials, c Call) error {
	role := creds.AccessKeyID
	var probe Probe
	for _, p := range append(Probes("01RUN", true), AuditorProbe()) {
		if p.Role == role {
			probe = p
		}
	}
	allowed := (c == probe.Allowed && !f.denyAllow[role]) || (c == probe.Forbidden && f.allowExtra[role])
	if allowed {
		return nil
	}
	return &labkit.S3Error{Status: http.StatusForbidden, Code: "AccessDenied", Op: c.String()}
}

func (f *fakeStore) KeyUsers(context.Context) ([]string, error) { return f.users, nil }

func (f *fakeStore) Now() time.Time { return now }

func evaluate(t *testing.T, f *fakeStore) checks.Report {
	t.Helper()
	rep, err := Evaluate(context.Background(), f, "01RUN", true)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestRolesWithIdentityProviderPass(t *testing.T) {
	f := newStore()
	f.auditor = true
	rep := evaluate(t, f)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	roles := rep.Details["roles"].([]RoleResult)
	if len(roles) != 6 {
		t.Fatalf("roles = %+v", roles)
	}
	for _, r := range roles {
		if !r.Assumed || !r.Allowed || !r.Forbidden || r.ExpiresInSeconds > 3600 {
			t.Errorf("role %+v", r)
		}
	}
}

// A refused role records what was asked and with which token: the request's
// role ARN, session name and duration, the token's non-secret claims and
// whether the issuer publishes its signing key, and the refusal with its
// code; the report carries the issuer's discovery summary. A run then tells
// a refused token from a refused request.
func TestRefusedRoleRecordsTheRequestAndTheToken(t *testing.T) {
	f := newStore()
	f.auditor, f.jwt = true, true
	f.refuse = map[string]error{"export-reader": &labkit.S3Error{Status: http.StatusBadRequest, Code: "InvalidArgument",
		Op: "assume role export-reader", Message: "invalid request", RequestID: "tx1"}}
	rep := evaluate(t, f)
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "export-reader: assume refused: assume role export-reader: 400 InvalidArgument") {
		t.Fatalf("verdict %s, observations %v", rep.Verdict, rep.Observations)
	}
	var got RoleResult
	for _, r := range rep.Details["roles"].([]RoleResult) {
		if r.Role == "export-reader" {
			got = r
		}
	}
	if got.Assumed || got.Request != labkit.NewSTSRequest("export-reader", time.Hour) {
		t.Errorf("role %+v, want the refused request recorded", got)
	}
	if got.Token == nil || got.Token.Subject != "system:serviceaccount:officina-system:officina-bootloader" ||
		got.Token.Issuer != "https://kubernetes.default.svc.cluster.local" || got.Token.LifetimeSeconds != 600 || !got.Token.KeyPublished {
		t.Errorf("token claims %+v", got.Token)
	}
	if !strings.Contains(got.Refusal, "400 InvalidArgument") || !strings.Contains(got.Refusal, "tx1") {
		t.Errorf("refusal %q", got.Refusal)
	}
	if is, ok := rep.Details["issuer"].(labkit.IssuerInfo); !ok || is.JWKSURI == "" || len(is.Keys) != 1 {
		t.Errorf("issuer details %+v", rep.Details["issuer"])
	}
	// An assumed role records its request too.
	for _, r := range rep.Details["roles"].([]RoleResult) {
		if r.Role == "evidence-writer" && (!r.Assumed || r.Request.RoleARN != "arn:aws:iam:::role/evidence-writer" || r.Refusal != "") {
			t.Errorf("assumed role %+v", r)
		}
	}
}

func TestAuditorRoleStaysRedWithoutIdentityProvider(t *testing.T) {
	rep := evaluate(t, newStore())
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "auditor-read: the identity provider is not available") {
		t.Errorf("verdict %s, observations %v", rep.Verdict, rep.Observations)
	}
	// Only the parts that need the identity provider fail: the auditor role
	// and, on a test lab, the deployer-client probes of the evidence roles.
	for _, o := range rep.Observations {
		if !strings.Contains(o, "the identity provider is not available") {
			t.Errorf("a part without the identity provider failed: %s", o)
		}
	}
}

func TestSTSFailures(t *testing.T) {
	cases := map[string]struct {
		change func(*fakeStore)
		want   string
	}{
		"forbidden call allowed": {func(f *fakeStore) { f.allowExtra["export-reader"] = true }, "export-reader: forbidden call PUT officina-evidence/smoke/01RUN-sts succeeded"},
		"allowed call refused":   {func(f *fakeStore) { f.denyAllow["worm-probe"] = true }, "worm-probe: allowed call"},
		"untrusted account":      {func(f *fakeStore) { f.trust["evidence-writer"] = WrongAccount }, "accepted a token of officina-smoke/default"},
		"role not assumable":     {func(f *fakeStore) { delete(f.trust, "export-reader") }, "export-reader: assume refused"},
		"long credentials":       {func(f *fakeStore) { f.lifetime = 2 * time.Hour }, "expire in 7200 s"},
		"extra static key":       {func(f *fakeStore) { f.users = append(f.users, "legacy") }, "user legacy holds a static key"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newStore()
			f.auditor = true
			c.change(f)
			rep := evaluate(t, f)
			if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
				t.Errorf("verdict %s, observations %v, want %q", rep.Verdict, rep.Observations, c.want)
			}
		})
	}
}

// The probe role is assumed for a session shorter than its maximum. A
// gateway that ignores the requested lifetime and hands out one-hour
// credentials is found: each role's expiry is held against the lifetime
// requested for that role, not against one hour for all.
func TestGatewayIgnoringTheRequestedLifetimeFails(t *testing.T) {
	var short Probe
	for _, p := range Probes("01RUN", true) {
		if p.Lifetime < time.Hour {
			short = p
		}
	}
	if short.Role != labkit.ProbeRole || short.Lifetime != labkit.ProbeSession {
		t.Fatalf("the probe with a short session is %+v, want %s for %s", short, labkit.ProbeRole, labkit.ProbeSession)
	}

	f := newStore()
	f.auditor = true
	f.lifetime = time.Hour
	rep := evaluate(t, f)
	want := "role worm-probe: credentials expire in 3600 s, want within 900 s"
	if rep.Verdict != checks.Fail || !slices.Contains(rep.Observations, want) {
		t.Errorf("verdict %s, observations %v, want %q", rep.Verdict, rep.Observations, want)
	}
	if len(rep.Observations) != 1 {
		t.Errorf("only the role with the short session may fail: %v", rep.Observations)
	}

	// The lifetimes the gateway honours pass, each role within its own.
	f.lifetime = 0
	rep = evaluate(t, f)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	for _, r := range rep.Details["roles"].([]RoleResult) {
		if r.Role == labkit.ProbeRole && r.ExpiresInSeconds != 900 {
			t.Errorf("role %+v, want an expiry of 900 s", r)
		}
	}
}

func TestConformanceWriterOnlyOnTestLabs(t *testing.T) {
	for _, p := range Probes("x", false) {
		if p.Role == "conformance-writer" {
			t.Error("conformance-writer probed on a lab without conformance")
		}
	}
	if len(Probes("x", true)) != 5 {
		t.Error("conformance-writer not probed on a test lab")
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}
