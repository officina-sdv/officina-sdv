// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// generatedKeys lists every generated value as namespace/secret → keys. The
// Harbor chart reads them through its existing-secret values, and Argo CD
// reads its server key from argocd-secret.
var generatedKeys = map[string][]string{
	"harbor/harbor-core-internal":        {"secret"},
	"harbor/harbor-core-token":           {"tls.crt", "tls.key"},
	"harbor/harbor-xsrf":                 {"CSRF_KEY"},
	"harbor/harbor-jobservice-internal":  {"JOBSERVICE_SECRET"},
	"harbor/harbor-registry-http":        {"REGISTRY_HTTP_SECRET"},
	"harbor/harbor-registry-credentials": {"REGISTRY_PASSWD", "REGISTRY_HTPASSWD"},
	"harbor/harbor-database":             {"password"},
	"harbor/harbor-valkey":               {"REDIS_PASSWORD"},
	"harbor/harbor-secret-key":           {"secretKey"},
	"harbor/harbor-admin":                {"HARBOR_ADMIN_PASSWORD"},
	"argocd/argocd-secret":               {"server.secretkey"},
}

func ensureAll(ctx context.Context, kube *fake.Clientset, log *slog.Logger) (int, error) {
	h, err := stages.EnsureHarborSecrets(ctx, kube, log)
	if err != nil {
		return h, err
	}
	a, err := stages.EnsureArgoCDServerKey(ctx, kube, log)
	return h + a, err
}

func secretValues(t *testing.T, kube *fake.Clientset) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for id, keys := range generatedKeys {
		ns, name, _ := strings.Cut(id, "/")
		s, err := kube.CoreV1().Secrets(ns).Get(context.Background(), name, metav1.GetOptions{})
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		for _, k := range keys {
			v := s.Data[k]
			if len(v) == 0 {
				t.Errorf("%s: key %s is empty", id, k)
			}
			out[id+"/"+k] = v
		}
	}
	return out
}

func TestGeneratedSecretsThroughTheKubernetesAPI(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewSimpleClientset()
	var logs bytes.Buffer
	n, err := ensureAll(ctx, kube, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if n != len(generatedKeys) {
		t.Errorf("created %d Secrets, want %d", n, len(generatedKeys))
	}
	values := secretValues(t, kube)

	// Only Secret creations in harbor and argocd: nothing goes through
	// OpenTofu, whose state lives in Secrets named tfstate-*.
	for _, a := range kube.Actions() {
		if a.GetVerb() == "get" || a.GetVerb() == "list" {
			continue
		}
		ca, ok := a.(k8stesting.CreateAction)
		if !ok || a.GetVerb() != "create" || a.GetResource().Resource != "secrets" {
			t.Errorf("unexpected write %s %s", a.GetVerb(), a.GetResource().Resource)
			continue
		}
		s := ca.GetObject().(*corev1.Secret)
		if _, ok := generatedKeys[a.GetNamespace()+"/"+s.Name]; !ok {
			t.Errorf("unexpected Secret %s/%s", a.GetNamespace(), s.Name)
		}
	}

	if got := len(values["harbor/harbor-secret-key/secretKey"]); got != 16 {
		t.Errorf("Harbor secretKey has %d characters, want 16", got)
	}
	if got := len(values["harbor/harbor-admin/HARBOR_ADMIN_PASSWORD"]); got != 64 {
		t.Errorf("Harbor admin password has %d characters, want 64", got)
	}
	for id, v := range values {
		if strings.HasSuffix(id, "tls.crt") || strings.HasSuffix(id, "REGISTRY_HTPASSWD") || strings.HasSuffix(id, "secretKey") {
			continue
		}
		if strings.HasSuffix(id, "tls.key") {
			if b, _ := pem.Decode(v); b == nil {
				t.Errorf("%s is not a PEM key", id)
			}
			continue
		}
		if len(v) < 16 {
			t.Errorf("%s: generated value of %d bytes", id, len(v))
		}
	}
	if b, _ := pem.Decode(values["harbor/harbor-core-token/tls.crt"]); b == nil {
		t.Error("token signing certificate is not PEM")
	} else if _, err := x509.ParseCertificate(b.Bytes); err != nil {
		t.Errorf("token signing certificate: %v", err)
	}
	if !strings.HasPrefix(string(values["harbor/harbor-registry-credentials/REGISTRY_HTPASSWD"]), "harbor_registry_user:$2") {
		t.Error("registry htpasswd is not a bcrypt entry for the registry user")
	}

	for id, v := range values {
		if bytes.Contains(logs.Bytes(), v) {
			t.Errorf("value of %s appears in the logs", id)
		}
	}

	// Two labs never share a value.
	other := fake.NewSimpleClientset()
	if _, err := ensureAll(ctx, other, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	for id, v := range secretValues(t, other) {
		if bytes.Equal(v, values[id]) && !strings.HasSuffix(id, "REGISTRY_HTPASSWD") {
			t.Errorf("%s generated twice with the same value", id)
		}
	}
}

func TestSecondRunWritesNothing(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewSimpleClientset()
	if _, err := ensureAll(ctx, kube, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	before := secretValues(t, kube)
	kube.ClearActions()
	n, err := ensureAll(ctx, kube, slog.New(slog.DiscardHandler))
	if err != nil || n != 0 {
		t.Fatalf("second run: %d created, %v", n, err)
	}
	for _, a := range kube.Actions() {
		if a.GetVerb() != "get" && a.GetVerb() != "list" {
			t.Errorf("second run wrote: %s %s", a.GetVerb(), a.GetResource().Resource)
		}
	}
	for id, v := range secretValues(t, kube) {
		if !bytes.Equal(v, before[id]) {
			t.Errorf("%s changed on the second run", id)
		}
	}
}

func TestOnlyMissingSecretsAreCreated(t *testing.T) {
	ctx := context.Background()
	existing := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "harbor-secret-key", Namespace: "harbor"},
		Data:       map[string][]byte{"secretKey": []byte("0123456789abcdef")},
	}
	kube := fake.NewSimpleClientset(existing)
	n, err := stages.EnsureHarborSecrets(ctx, kube, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if want := len(generatedKeys) - 2; n != want {
		t.Errorf("created %d, want %d", n, want)
	}
	s, err := kube.CoreV1().Secrets("harbor").Get(ctx, "harbor-secret-key", metav1.GetOptions{})
	if err != nil || string(s.Data["secretKey"]) != "0123456789abcdef" {
		t.Errorf("the existing data encryption key was replaced: %v", err)
	}
}

func TestErrorsCarryNoValue(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewSimpleClientset()
	var created [][]byte
	kube.PrependReactor("create", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		for _, v := range a.(k8stesting.CreateAction).GetObject().(*corev1.Secret).Data {
			created = append(created, v)
		}
		return true, nil, errors.New("admission webhook refused the request")
	})
	var logs bytes.Buffer
	_, err := stages.EnsureHarborSecrets(ctx, kube, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err == nil {
		t.Fatal("a failed creation was not reported")
	}
	if len(created) == 0 {
		t.Fatal("no Secret creation was attempted")
	}
	for _, v := range created {
		if strings.Contains(err.Error(), string(v)) || bytes.Contains(logs.Bytes(), v) {
			t.Error("a generated value appears in the error or the logs")
		}
	}
}
