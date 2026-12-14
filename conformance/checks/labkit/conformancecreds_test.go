// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit/labkittest"
)

const (
	clientSecret = "conformance-client-secret-0123456789"
	kcToken      = "keycloak-access-token-abcdef"
	saToken      = "projected-service-account-token"
	baoToken     = "openbao-client-token-xyz"
)

// fakeKeycloak is the token endpoint and the user part of the admin API of
// realm officina.
type fakeKeycloak struct {
	mu       sync.Mutex
	requests []string
	users    map[string]map[string]any // by id
	// clients are the attributes of realm officina's clients, by client ID
	// (view on clients).
	clients map[string]map[string]any
	// signIns are the users that may sign in with the password grant.
	signIns map[string]signIn
}

type signIn struct {
	password string
	roles    []string
	// notSetUp makes the identity provider refuse the sign-in as it does
	// for a user whose profile is incomplete.
	notSetUp bool
}

// fakeJWT is an unsigned token with the given claims.
func fakeJWT(claims map[string]any) string {
	b, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc(b) + ".c2ln"
}

func (k *fakeKeycloak) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.requests = append(k.requests, r.Method+" "+r.URL.Path)
		if r.URL.Path == "/realms/officina/protocol/openid-connect/token" {
			_ = r.ParseForm()
			id, secret, ok := r.BasicAuth()
			if !ok {
				id, secret = r.Form.Get("client_id"), r.Form.Get("client_secret")
			}
			if id != "officina-conformance" || secret != clientSecret {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			switch r.Form.Get("grant_type") {
			case "client_credentials":
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": kcToken, "expires_in": 300, "token_type": "Bearer"})
			case "password":
				// A smoke user signs in through the runner's client.
				u, ok := k.signIns[r.Form.Get("username")]
				if !ok || u.password != r.Form.Get("password") {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"Invalid user credentials"}`))
					return
				}
				if u.notSetUp {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"Account is not fully set up"}`))
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fakeJWT(map[string]any{
					"preferred_username": r.Form.Get("username"), "realm_access": map[string]any{"roles": u.roles},
				}), "token_type": "Bearer"})
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+kcToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		const users = "/admin/realms/officina/users"
		// The runner never creates a user nor changes one's groups or
		// password: any such request fails the test.
		switch {
		case r.Method == http.MethodGet && r.URL.Path == users:
			out := []map[string]any{}
			for _, u := range k.users {
				name, _ := u["username"].(string)
				if q := r.URL.Query().Get("username"); q != "" && name != q {
					continue
				}
				if q := r.URL.Query().Get("search"); q != "" && !strings.Contains(name, q) {
					continue
				}
				out = append(out, map[string]any{"id": u["id"], "username": name})
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.Method == http.MethodGet && r.URL.Path == "/admin/realms/officina/clients":
			// View on clients: the clients of a client ID, with attributes.
			out := []map[string]any{}
			if attrs, ok := k.clients[r.URL.Query().Get("clientId")]; ok {
				out = append(out, map[string]any{"id": "cid-" + r.URL.Query().Get("clientId"), "clientId": r.URL.Query().Get("clientId"), "attributes": attrs})
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, users+"/"):
			delete(k.users, strings.TrimPrefix(r.URL.Path, users+"/"))
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected identity provider request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

// fakeBao answers the Kubernetes login and KV metadata reads; any other
// path is a test failure.
type fakeBao struct {
	mu       sync.Mutex
	requests []string
	login    map[string]any
	metadata map[string]string // leaf path below kv/metadata/ -> rotatedAt
}

func (b *fakeBao) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.requests = append(b.requests, r.Method+" "+r.URL.Path)
		if r.URL.Path == "/v1/auth/kubernetes/login" {
			_ = json.NewDecoder(r.Body).Decode(&b.login)
			if b.login["role"] != "officina-conformance" || b.login["jwt"] != saToken {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": baoToken, "lease_duration": 600}})
			return
		}
		if r.Header.Get("X-Vault-Token") != baoToken {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		rest, ok := strings.CutPrefix(r.URL.Path, "/v1/kv/metadata/")
		if !ok {
			t.Errorf("request outside kv/metadata/: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method == "LIST" {
			// The lab gateway refuses the method, as Envoy refuses
			// methods it does not know.
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodGet && r.URL.Query().Get("list") == "true" {
			prefix := strings.TrimSuffix(rest, "/") + "/"
			seen := map[string]bool{}
			var keys []string
			for p := range b.metadata {
				tail, ok := strings.CutPrefix(p, prefix)
				if !ok {
					continue
				}
				k := tail
				if i := strings.Index(tail, "/"); i >= 0 {
					k = tail[:i+1]
				}
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
			}
			if len(keys) == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": keys}})
			return
		}
		at, ok := b.metadata[rest]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"custom_metadata": map[string]any{"rotatedAt": at}, "versions": map[string]any{}}})
	})
}

type credsLab struct {
	env *checks.Env
	k   *labkit.Kube
	kc  *fakeKeycloak
	bao *fakeBao
}

func newCredsLab(t *testing.T, objects ...runtime.Object) *credsLab {
	t.Helper()
	l := &credsLab{kc: &fakeKeycloak{users: map[string]map[string]any{}},
		bao: &fakeBao{metadata: map[string]string{
			"officina/sso/harbor":                "2026-10-30T10:00:00Z",
			"officina/sso/openbao":               "2026-10-29T10:00:00Z",
			"officina/harbor/admin":              "2026-10-31T10:00:00Z",
			"officina/smoke/canary":              "2026-11-01T09:00:00Z",
			"officina/handover/x":                "2026-11-01T09:00:00Z",
			"officina/keycloak/db":               "2026-10-20T10:00:00Z",
			"officina/rgw/admin":                 "2026-10-21T10:00:00Z",
			"officina/harbor/robots/officina-ci": "2026-10-31T11:00:00Z",
		}}}
	kcSrv := httptest.NewServer(l.kc.handler(t))
	t.Cleanup(kcSrv.Close)
	baoSrv := httptest.NewServer(l.bao.handler(t))
	t.Cleanup(baoSrv.Close)
	l.k = labkittest.Kube(objects...)
	l.k.Core.(*fake.Clientset).PrependReactor("create", "serviceaccounts", func(a k8stesting.Action) (bool, runtime.Object, error) {
		ca, ok := a.(k8stesting.CreateAction)
		if !ok || ca.GetSubresource() != "token" {
			return false, nil, nil
		}
		tr := ca.GetObject().(*authenticationv1.TokenRequest)
		if ca.GetNamespace() != "officina-conformance" {
			return true, nil, errors.New("token for a service account outside officina-conformance")
		}
		if len(tr.Spec.Audiences) != 1 || tr.Spec.Audiences[0] != "openbao" || tr.Spec.ExpirationSeconds == nil || *tr.Spec.ExpirationSeconds > 600 {
			return true, nil, errors.New("token request without audience openbao or longer than 10 minutes")
		}
		tr.Status.Token = saToken
		return true, tr, nil
	})
	l.env = &checks.Env{RunID: "01RUN", Lab: checks.Lab{Name: "lab1", DNSZone: "lab1.example.org"},
		Keycloak: checks.Endpoint{URL: kcSrv.URL}, OpenBao: checks.Endpoint{URL: baoSrv.URL}}
	return l
}

func keycloakSecret() *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "officina-conformance", Name: "officina-conformance-keycloak"},
		Data:       map[string][]byte{"clientId": []byte("officina-conformance"), "clientSecret": []byte(clientSecret)},
	}
}

func conformanceAccount() *corev1.ServiceAccount {
	return &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "officina-conformance", Name: "officina-conformance"}}
}

// The runner administers the smoke users with the client credentials of the
// conformance namespace, only for names with the prefix smoke-.
func TestSmokeAdminFromTheConformanceNamespace(t *testing.T) {
	l := newCredsLab(t, keycloakSecret())
	ctx := context.Background()
	a, err := labkit.NewSmokeAdmin(ctx, l.env, l.k)
	if err != nil {
		t.Fatalf("smoke admin: %v", err)
	}
	// A smoke user of an earlier run, which the run hygiene removes.
	l.kc.users["id-a"] = map[string]any{"id": "id-a", "username": "smoke-officina-viewer-01RUN"}
	names, err := a.Users(ctx)
	if err != nil || !slices.Equal(names, []string{"smoke-officina-viewer-01RUN"}) {
		t.Errorf("smoke users %v, %v", names, err)
	}
	if err := a.DeleteUser(ctx, "smoke-officina-viewer-01RUN"); err != nil || len(l.kc.users) != 0 {
		t.Errorf("delete: %v, users left %d", err, len(l.kc.users))
	}
	// Deleting a user that is gone succeeds (hygiene).
	if err := a.DeleteUser(ctx, "smoke-officina-viewer-01RUN"); err != nil {
		t.Errorf("delete a missing user: %v", err)
	}

	// Any other name is refused before a request is sent.
	before := len(l.kc.requests)
	for _, name := range []string{"admin", "officina-admin", "xsmoke-a", "Smoke-a", ""} {
		if err := a.DeleteUser(ctx, name); err == nil {
			t.Errorf("delete %q accepted", name)
		}
	}
	if len(l.kc.requests) != before {
		t.Errorf("refused names reached the identity provider: %v", l.kc.requests[before:])
	}
}

// A stable smoke user signs in through the runner's client with the password
// grant; the sign-in returns the realm roles of the user's token. A refused
// sign-in names the user and the refusal, never the password.
func TestSmokeUserSignIn(t *testing.T) {
	l := newCredsLab(t, keycloakSecret())
	const pw = "smoke-viewer-password-0123456789abcdef"
	l.kc.signIns = map[string]signIn{"smoke-officina-viewer": {password: pw, roles: []string{"offline_access", "officina-viewer"}}}
	ctx := context.Background()
	a, err := labkit.NewSmokeAdmin(ctx, l.env, l.k)
	if err != nil {
		t.Fatal(err)
	}
	roles, err := a.SignIn(ctx, "smoke-officina-viewer", pw)
	if err != nil || !slices.Equal(roles, []string{"officina-viewer", "offline_access"}) {
		t.Fatalf("sign-in: roles %v, %v", roles, err)
	}
	_, err = a.SignIn(ctx, "smoke-officina-viewer", "wrong-"+pw)
	if err == nil || !strings.Contains(err.Error(), "smoke-officina-viewer") || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), pw) {
		t.Errorf("refused sign-in: %v", err)
	}
	// A refusal carries the identity provider's error and description, which
	// hold no secret.
	if err == nil || !strings.Contains(err.Error(), "invalid_grant") || !strings.Contains(err.Error(), "Invalid user credentials") {
		t.Errorf("refused sign-in without the provider's error: %v", err)
	}
	l.kc.signIns["smoke-norole"] = signIn{password: pw, notSetUp: true}
	_, err = a.SignIn(ctx, "smoke-norole", pw)
	if err == nil || !strings.Contains(err.Error(), "400") || !strings.Contains(err.Error(), "Account is not fully set up") || strings.Contains(err.Error(), pw) {
		t.Errorf("sign-in of an incomplete account: %v", err)
	}
	// Only smoke users sign in.
	before := len(l.kc.requests)
	if _, err := a.SignIn(ctx, "admin", pw); err == nil {
		t.Error("a sign-in as admin was attempted")
	}
	if len(l.kc.requests) != before {
		t.Errorf("a refused name reached the identity provider: %v", l.kc.requests[before:])
	}
}

// A stable smoke user's access token is handed to the checks that present it
// elsewhere (the object store's auditor role); only smoke users sign in.
func TestSmokeUserToken(t *testing.T) {
	l := newCredsLab(t, keycloakSecret())
	const pw = "smoke-auditor-password-0123456789abcdef"
	l.kc.signIns = map[string]signIn{"smoke-officina-auditor": {password: pw, roles: []string{"officina-auditor"}}}
	ctx := context.Background()
	a, err := labkit.NewSmokeAdmin(ctx, l.env, l.k)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := a.Token(ctx, "smoke-officina-auditor", pw)
	if err != nil || len(strings.Split(tok, ".")) != 3 {
		t.Fatalf("token %q, %v", tok, err)
	}
	if _, err := a.Token(ctx, "smoke-officina-auditor", "wrong-"+pw); err == nil || strings.Contains(err.Error(), pw) {
		t.Errorf("refused sign-in: %v", err)
	}
	if _, err := a.Token(ctx, "admin", pw); err == nil {
		t.Error("a token of admin was requested")
	}
}

// The stable smoke users' credentials come from the one Secret the handshake
// writes in the conformance namespace; without it the lab has no
// conformance.
func TestSmokeCredentials(t *testing.T) {
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "officina-conformance", Name: "officina-conformance-smoke-users"},
		Data:       map[string][]byte{"smoke-officina-viewer": []byte("pw-viewer"), "smoke-norole": []byte("pw-norole")},
	}
	l := newCredsLab(t, sec)
	got, err := labkit.SmokeCredentials(context.Background(), l.k)
	if err != nil || len(got) != 2 || got["smoke-officina-viewer"] != "pw-viewer" || got["smoke-norole"] != "pw-norole" {
		t.Errorf("credentials %d, %v", len(got), err)
	}
	if _, err := labkit.SmokeCredentials(context.Background(), newCredsLab(t).k); !errors.Is(err, labkit.ErrNeedsConformance) {
		t.Errorf("without the Secret: %v, want ErrNeedsConformance", err)
	}
}

func TestSmokeAdminNeedsConformance(t *testing.T) {
	l := newCredsLab(t)
	_, err := labkit.NewSmokeAdmin(context.Background(), l.env, l.k)
	if !errors.Is(err, labkit.ErrNeedsConformance) {
		t.Fatalf("without the Secret: %v, want ErrNeedsConformance", err)
	}
	if !strings.Contains(err.Error(), "conformance.enabled") {
		t.Errorf("message %q does not name conformance.enabled", err)
	}
	if len(l.kc.requests) != 0 {
		t.Errorf("identity provider requests without credentials: %v", l.kc.requests)
	}
}

// The runner reads secret metadata with a projected token of the
// conformance service account; it never reads a value.
func TestSecretMetadataFromTheConformanceNamespace(t *testing.T) {
	l := newCredsLab(t, conformanceAccount())
	ctx := context.Background()
	m, err := labkit.NewSecretMetadata(ctx, l.env, l.k)
	if err != nil {
		t.Fatalf("secret metadata: %v", err)
	}
	if l.bao.login["role"] != "officina-conformance" {
		t.Errorf("login %v", l.bao.login)
	}
	at, ok, err := m.RotatedAt(ctx, "kv/officina/sso/harbor")
	if err != nil || !ok || !at.Equal(time.Date(2026, 10, 30, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("rotatedAt %v %v %v", at, ok, err)
	}
	if _, ok, err := m.RotatedAt(ctx, "kv/officina/sso/missing"); err != nil || ok {
		t.Errorf("missing entry: ok %v, err %v", ok, err)
	}
	if _, _, err := m.RotatedAt(ctx, "kv/other/x"); err == nil {
		t.Error("a path outside kv/officina/ was read")
	}
	paths, err := m.Paths(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"kv/officina/harbor/admin", "kv/officina/harbor/robots/officina-ci", "kv/officina/handover/x",
		"kv/officina/keycloak/db", "kv/officina/rgw/admin", "kv/officina/smoke/canary",
		"kv/officina/sso/harbor", "kv/officina/sso/openbao",
	}
	slices.Sort(paths)
	slices.Sort(want)
	if !slices.Equal(paths, want) {
		t.Errorf("paths %v, want %v", paths, want)
	}
	for _, r := range l.bao.requests {
		if strings.Contains(r, "/v1/kv/data/") || strings.Contains(r, "/v1/sys/") {
			t.Errorf("request %s", r)
		}
	}
}

func TestSecretMetadataNeedsConformance(t *testing.T) {
	l := newCredsLab(t)
	l.k.Core.(*fake.Clientset).PrependReactor("create", "serviceaccounts", func(a k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errNotFound()
	})
	_, err := labkit.NewSecretMetadata(context.Background(), l.env, l.k)
	if !errors.Is(err, labkit.ErrNeedsConformance) {
		t.Fatalf("without the service account: %v, want ErrNeedsConformance", err)
	}
	if len(l.bao.requests) != 0 {
		t.Errorf("secret store requests without credentials: %v", l.bao.requests)
	}
}

func errNotFound() error {
	return &notFound{}
}

type notFound struct{}

func (*notFound) Error() string { return `serviceaccounts "officina-conformance" not found` }
func (*notFound) Status() metav1.Status {
	return metav1.Status{Status: metav1.StatusFailure, Code: http.StatusNotFound, Reason: metav1.StatusReasonNotFound}
}
