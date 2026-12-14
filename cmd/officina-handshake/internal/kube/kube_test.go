// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kube_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/kube"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/rotation"
)

// fakeAPI keeps objects by API path. A patch of a workload's template
// rolls it out at once; a force-sync annotation on an ExternalSecret
// refreshes it, and a Secret write is reconciled by the database operator.
type fakeAPI struct {
	mu      sync.Mutex
	objects map[string]map[string]any
	patches []string
	rv      int
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer sa-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	p := r.URL.Path
	if p == "/apis/external-secrets.io/v1/externalsecrets" {
		var items []any
		for k, o := range f.objects {
			if strings.Contains(k, "/externalsecrets/") {
				items = append(items, o)
			}
		}
		writeJSON(w, map[string]any{"items": items})
		return
	}
	switch r.Method {
	case http.MethodGet:
		o, ok := f.objects[p]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, o)
	case http.MethodDelete:
		delete(f.objects, p)
	case http.MethodPost, http.MethodPut:
		var o map[string]any
		_ = json.NewDecoder(r.Body).Decode(&o)
		key := p
		if r.Method == http.MethodPost {
			key = p + "/" + o["metadata"].(map[string]any)["name"].(string)
			if _, exists := f.objects[key]; exists {
				w.WriteHeader(http.StatusConflict)
				return
			}
		}
		f.rv++
		o["metadata"].(map[string]any)["resourceVersion"] = strconv.Itoa(f.rv)
		f.objects[key] = o
		// The database operator reconciles a role's password Secret.
		if strings.HasPrefix(key, "/api/v1/namespaces/keycloak/secrets/keycloak-db-keycloak-") {
			role := strings.ReplaceAll(strings.TrimPrefix(key, "/api/v1/namespaces/keycloak/secrets/keycloak-db-"), "-", "_")
			c := f.objects["/apis/postgresql.cnpg.io/v1/namespaces/keycloak/clusters/keycloak-db"]
			c["status"].(map[string]any)["managedRolesStatus"].(map[string]any)["passwordStatus"].(map[string]any)[role] =
				map[string]any{"resourceVersion": strconv.Itoa(f.rv)}
		}
		writeJSON(w, o)
	case http.MethodPatch:
		f.patches = append(f.patches, p+" "+r.Header.Get("Content-Type"))
		var patch map[string]any
		_ = json.NewDecoder(r.Body).Decode(&patch)
		o := f.objects[p]
		if o == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if strings.HasPrefix(p, "/apis/postgresql.cnpg.io/") {
			// The database operator reconciles the managed roles at once.
			f.rv++
			mergePatch(o, patch)
			var names []any
			roles, _ := o["spec"].(map[string]any)["managed"].(map[string]any)["roles"].([]any)
			for _, r := range roles {
				names = append(names, r.(map[string]any)["name"])
			}
			mrs := o["status"].(map[string]any)["managedRolesStatus"].(map[string]any)
			mrs["byStatus"] = map[string]any{"reconciled": names}
			writeJSON(w, o)
			return
		}
		if strings.Contains(p, "/externalsecrets/") {
			o["status"] = map[string]any{"refreshTime": time.Now().UTC().Add(time.Second).Format(time.RFC3339),
				"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}
		} else {
			md := o["metadata"].(map[string]any)
			md["generation"] = md["generation"].(float64) + 1
			o["status"] = map[string]any{"observedGeneration": md["generation"], "replicas": 2, "updatedReplicas": 2, "availableReplicas": 2, "readyReplicas": 2}
		}
		writeJSON(w, o)
	}
}

// mergePatch applies a JSON merge patch (RFC 7396) to o.
func mergePatch(o, patch map[string]any) {
	for k, v := range patch {
		switch pv := v.(type) {
		case nil:
			delete(o, k)
		case map[string]any:
			cur, ok := o[k].(map[string]any)
			if !ok {
				cur = map[string]any{}
				o[k] = cur
			}
			mergePatch(cur, pv)
		default:
			o[k] = v
		}
	}
}

func newClient(t *testing.T) (*fakeAPI, *kube.Client) {
	t.Helper()
	f := &fakeAPI{objects: map[string]map[string]any{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, &kube.Client{APIServer: srv.URL, Token: "sa-token", HTTP: srv.Client(), Poll: time.Millisecond}
}

func TestSecrets(t *testing.T) {
	f, c := newClient(t)
	ctx := context.Background()
	if s, err := c.Secret(ctx, "officina-conformance", "officina-conformance-keycloak"); s != nil || err != nil {
		t.Errorf("missing Secret %v %v", s, err)
	}
	data := map[string]string{"clientId": "officina-conformance", "clientSecret": "s"}
	if err := c.PutSecret(ctx, "officina-conformance", "officina-conformance-keycloak", data); err != nil {
		t.Fatal(err)
	}
	data["clientSecret"] = "s2"
	if err := c.PutSecret(ctx, "officina-conformance", "officina-conformance-keycloak", data); err != nil {
		t.Fatal(err)
	}
	got, err := c.Secret(ctx, "officina-conformance", "officina-conformance-keycloak")
	if err != nil || got["clientSecret"] != "s2" || got["clientId"] != "officina-conformance" {
		t.Errorf("read back %v %v", got, err)
	}
	raw := f.objects["/api/v1/namespaces/officina-conformance/secrets/officina-conformance-keycloak"]["data"].(map[string]any)
	if b, _ := base64.StdEncoding.DecodeString(raw["clientSecret"].(string)); string(b) != "s2" {
		t.Errorf("data not base64: %v", raw)
	}
	if err := c.DeleteSecret(ctx, "officina-conformance", "officina-conformance-keycloak"); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteSecret(ctx, "officina-conformance", "officina-conformance-keycloak"); err != nil {
		t.Errorf("deleting a missing Secret: %v", err)
	}
}

func TestRolloutRestartAndWait(t *testing.T) {
	f, c := newClient(t)
	ctx := context.Background()
	f.objects["/apis/apps/v1/namespaces/harbor/deployments/harbor-core"] = map[string]any{
		"metadata": map[string]any{"name": "harbor-core", "generation": float64(1)}, "spec": map[string]any{"replicas": 2}}
	cons := rotation.Consumer{Namespace: "harbor", Kind: "Deployment", Name: "harbor-core"}
	if err := c.RolloutRestart(ctx, cons); err != nil {
		t.Fatal(err)
	}
	if len(f.patches) != 1 || !strings.Contains(f.patches[0], "strategic-merge-patch") {
		t.Errorf("patches %v", f.patches)
	}
	if err := c.WaitRollout(ctx, cons); err != nil {
		t.Errorf("wait: %v", err)
	}
	if err := c.RolloutRestart(ctx, rotation.Consumer{Namespace: "x", Kind: "CronJob", Name: "y"}); err == nil {
		t.Error("restarted an unsupported kind")
	}
}

func TestWaitDeliveredForcesTheSync(t *testing.T) {
	f, c := newClient(t)
	ctx := context.Background()
	f.objects["/apis/external-secrets.io/v1/namespaces/harbor/externalsecrets/harbor-oidc"] = map[string]any{
		"metadata": map[string]any{"name": "harbor-oidc", "namespace": "harbor"},
		"spec":     map[string]any{"data": []any{map[string]any{"secretKey": "secret", "remoteRef": map[string]any{"key": "officina/sso/harbor", "property": "clientSecret"}}}},
	}
	f.objects["/apis/external-secrets.io/v1/namespaces/other/externalsecrets/unrelated"] = map[string]any{
		"metadata": map[string]any{"name": "unrelated", "namespace": "other"},
		"spec":     map[string]any{"dataFrom": []any{map[string]any{"extract": map[string]any{"key": "officina/other"}}}},
	}
	// The ExternalSecret's target holds the property as is under "secret".
	f.objects["/api/v1/namespaces/harbor/secrets/harbor-oidc"] = map[string]any{
		"metadata": map[string]any{"name": "harbor-oidc"}, "data": map[string]any{"secret": base64.StdEncoding.EncodeToString([]byte("v"))}}
	e := rotation.Entry{Name: "sso-harbor", Path: "kv/officina/sso/harbor"}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := c.WaitDelivered(ctx, e, "clientSecret", "v"); err != nil {
		t.Fatal(err)
	}
	if len(f.patches) != 1 || !strings.Contains(f.patches[0], "/harbor/externalsecrets/harbor-oidc") {
		t.Errorf("patches %v, want the force-sync of harbor-oidc only", f.patches)
	}
	if err := c.WaitDelivered(ctx, rotation.Entry{Name: "x", Path: "kv/officina/none"}, "k", "v"); err == nil {
		t.Error("an entry no ExternalSecret reads was reported delivered")
	}
}

func TestDatabaseRolePasswords(t *testing.T) {
	f, c := newClient(t)
	ctx := context.Background()
	const clusterPath = "/apis/postgresql.cnpg.io/v1/namespaces/keycloak/clusters/keycloak-db"
	role := func(name string) map[string]any {
		return map[string]any{"name": name, "ensure": "present", "login": true, "inRoles": []any{"keycloak"},
			"passwordSecret": map[string]any{"name": "keycloak-db-" + strings.ReplaceAll(name, "_", "-")}}
	}
	f.objects[clusterPath] = map[string]any{
		"metadata": map[string]any{"name": "keycloak-db"},
		"spec":     map[string]any{"managed": map[string]any{"roles": []any{role("keycloak_a"), role("keycloak_b")}}},
		"status":   map[string]any{"managedRolesStatus": map[string]any{"passwordStatus": map[string]any{}}},
	}
	f.objects["/api/v1/namespaces/keycloak/secrets/keycloak-db-keycloak-a"] = map[string]any{
		"metadata": map[string]any{"name": "keycloak-db-keycloak-a", "resourceVersion": "1"},
		"data":     map[string]any{"username": base64.StdEncoding.EncodeToString([]byte("keycloak_a")), "password": base64.StdEncoding.EncodeToString([]byte("old"))},
	}
	rolesOf := func() map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, r := range f.objects[clusterPath]["spec"].(map[string]any)["managed"].(map[string]any)["roles"].([]any) {
			m := r.(map[string]any)
			out[m["name"].(string)] = m
		}
		return out
	}
	if err := c.SetRolePassword(ctx, "keycloak_b", "pw"); err != nil {
		t.Fatal(err)
	}
	s, _ := c.Secret(ctx, "keycloak", "keycloak-db-keycloak-b")
	if s["username"] != "keycloak_b" || s["password"] != "pw" {
		t.Errorf("role Secret %v", s)
	}

	// Disabling a role is NOLOGIN with the password removed, in the Cluster,
	// never an empty password in its Secret.
	if err := c.DisableRole(ctx, "keycloak_a"); err != nil {
		t.Fatal(err)
	}
	roles := rolesOf()
	a, b := roles["keycloak_a"], roles["keycloak_b"]
	if a["login"] != false || a["disablePassword"] != true || a["passwordSecret"] != nil {
		t.Errorf("disabled role %v, want login false, disablePassword true and no passwordSecret", a)
	}
	if a["ensure"] != "present" || len(a["inRoles"].([]any)) != 1 {
		t.Errorf("disabling changed the role's other fields: %v", a)
	}
	if b["login"] != true || b["disablePassword"] != nil || b["passwordSecret"] == nil {
		t.Errorf("the active role changed: %v", b)
	}
	if s, _ := c.Secret(ctx, "keycloak", "keycloak-db-keycloak-a"); s["password"] != "old" {
		t.Errorf("disabling wrote the role's Secret (password now %d characters)", len(s["password"]))
	}

	// A new password enables the role again.
	if err := c.SetRolePassword(ctx, "keycloak_a", "pw2"); err != nil {
		t.Fatal(err)
	}
	a = rolesOf()["keycloak_a"]
	if a["login"] != true || a["disablePassword"] == true || a["passwordSecret"] == nil {
		t.Errorf("renewed role %v, want login true with its passwordSecret", a)
	}
	if err := c.DisableRole(ctx, "keycloak_c"); err == nil {
		t.Error("a role the Cluster does not manage was disabled")
	}
}
