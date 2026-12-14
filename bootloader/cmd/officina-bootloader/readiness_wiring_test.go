// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// Exercise production client construction against an isolated TLS API fixture.
// Both typed and dynamic requests must carry the supplied run identity.
func TestExistingClusterReadinessUsesRunClientAndRejectsAPIDenial(t *testing.T) {
	for _, denied := range []bool{false, true} {
		t.Run(fmt.Sprintf("denied=%t", denied), func(t *testing.T) {
			var seen sync.Map
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("Authorization"); got != "Bearer synthetic-run-identity" {
					t.Errorf("wrong identity: %q", got)
				}
				if r.Method != http.MethodGet {
					t.Errorf("readiness mutated API: %s", r.Method)
				}
				seen.Store(r.URL.Path, true)
				w.Header().Set("Content-Type", "application/json")
				if denied {
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `{"apiVersion":"v1","kind":"Status","status":"Failure","reason":"Forbidden","code":403,"message":"fixture denies readiness"}`)
					return
				}
				name := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
				switch {
				case strings.Contains(r.URL.Path, "/customresourcedefinitions/"):
					fmt.Fprintf(w, `{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":%q},"status":{"conditions":[{"type":"Established","status":"True"}]}}`, name)
				case strings.Contains(r.URL.Path, "/deployments/"):
					fmt.Fprintf(w, `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":%q,"generation":2},"spec":{"replicas":2},"status":{"observedGeneration":2,"replicas":2,"updatedReplicas":2,"readyReplicas":2,"availableReplicas":2}}`, name)
				case strings.Contains(r.URL.Path, "/daemonsets/"):
					fmt.Fprintf(w, `{"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":%q,"generation":2},"status":{"observedGeneration":2,"desiredNumberScheduled":3,"updatedNumberScheduled":3,"numberReady":3,"numberAvailable":3}}`, name)
				case r.URL.Path == "/api/v1/nodes":
					fmt.Fprint(w, `{"apiVersion":"v1","kind":"NodeList","items":[{"metadata":{"name":"one"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},{"metadata":{"name":"two"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},{"metadata":{"name":"three"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}`)
				default:
					t.Errorf("unexpected API path %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
			cred := &identity.Credential{Kubeconfig: filepath.Join(t.TempDir(), "run.yaml")}
			writeFile(t, cred.Kubeconfig, []byte(fmt.Sprintf("apiVersion: v1\nkind: Config\nclusters:\n- name: fixture\n  cluster:\n    server: %s\n    certificate-authority-data: %s\nusers:\n- name: run\n  user: {token: synthetic-run-identity}\ncontexts:\n- name: run\n  context: {cluster: fixture, user: run}\ncurrent-context: run\n", server.URL, ca)), 0o600)
			cfg, _ := existingLab(t)
			st := existingClusterStage1(&session{cfg: cfg, d: deps{cluster: &clusterCredential{}}}, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			kube, applier, err := st.Connect(ctx, cred)
			if err != nil {
				t.Fatal(err)
			}
			if a, ok := applier.(stages.KubectlApplier); !ok || a.Kubeconfig != cred.Kubeconfig {
				t.Fatalf("applier does not use run config: %#v", applier)
			}
			err = st.Ready(ctx, kube, cred)
			if denied {
				if !apierrors.IsForbidden(err) {
					t.Fatalf("API denial lost: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			count := 0
			seen.Range(func(_, _ any) bool { count++; return true })
			want := 10
			if denied {
				want = 1
			}
			if count != want {
				t.Fatalf("queried %d distinct resources, want %d", count, want)
			}
		})
	}
}

func TestExistingClusterReadinessRefusesInvalidClientConfiguration(t *testing.T) {
	cfg, _ := existingLab(t)
	st := existingClusterStage1(&session{cfg: cfg, d: deps{cluster: &clusterCredential{}}}, nil)
	for _, tc := range []struct{ name, body string }{
		{"missing", ""},
		{"malformed", "not: [valid"},
		{"invalid CA", "apiVersion: v1\nkind: Config\nclusters:\n- name: fixture\n  cluster: {server: 'https://127.0.0.1:1', certificate-authority-data: bm90LWEtY2VydA==}\ncontexts:\n- name: fixture\n  context: {cluster: fixture}\ncurrent-context: fixture\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cred := &identity.Credential{Kubeconfig: filepath.Join(t.TempDir(), "invalid.yaml")}
			if tc.body != "" {
				writeFile(t, cred.Kubeconfig, []byte(tc.body), 0o600)
			}
			if kube, applier, err := st.Connect(context.Background(), cred); err == nil || kube != nil || applier != nil {
				t.Fatalf("invalid connect accepted: %v %v %v", kube, applier, err)
			}
			kube := fake.NewClientset()
			if err := st.Ready(context.Background(), kube, cred); err == nil {
				t.Fatal("invalid readiness client accepted")
			}
			if len(kube.Actions()) != 0 {
				t.Fatal("queried workloads before validating client configuration")
			}
		})
	}
}
