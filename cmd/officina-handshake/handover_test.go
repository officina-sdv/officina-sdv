// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

// fakeCreator records the Secrets handOverSecret creates.
type fakeCreator struct {
	ns, name, typ string
	data, labels  map[string]string
	err           error
}

func (f *fakeCreator) CreateSecret(_ context.Context, ns, name, typ string, data, labels, _ map[string]string) error {
	if f.err != nil {
		return f.err
	}
	f.ns, f.name, f.typ, f.data, f.labels = ns, name, typ, data, labels
	return nil
}

// The issued break-glass password goes only into the one-time Secret the
// deployer named, never to standard output.
func TestBreakGlassPasswordGoesToTheOneTimeSecret(t *testing.T) {
	c := &fakeCreator{}
	var stdout bytes.Buffer
	err := handOverSecret(context.Background(), c, "break-glass-keycloak-run1", &stdout, func(w io.Writer) error {
		_, err := io.WriteString(w, "issued-password-canary\n")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.ns != "officina-handshake" || c.name != "break-glass-keycloak-run1" || c.data["password"] != "issued-password-canary" {
		t.Errorf("Secret %s/%s data keys %d", c.ns, c.name, len(c.data))
	}
	if c.labels["app.kubernetes.io/component"] != "break-glass-handover" {
		t.Errorf("labels %v", c.labels)
	}
	if strings.Contains(stdout.String(), "canary") {
		t.Errorf("the password reached standard output: %q", stdout.String())
	}

	// A failed issue creates no Secret; a failed create never shows the value.
	c = &fakeCreator{}
	if err := handOverSecret(context.Background(), c, "x", &stdout, func(io.Writer) error { return errors.New("identity provider down") }); err == nil || c.name != "" {
		t.Errorf("failed issue: %v, Secret %q", err, c.name)
	}
	c = &fakeCreator{err: errors.New("forbidden")}
	err = handOverSecret(context.Background(), c, "x", &stdout, func(w io.Writer) error {
		_, err := io.WriteString(w, "issued-password-canary")
		return err
	})
	if err == nil || strings.Contains(err.Error(), "canary") || strings.Contains(stdout.String(), "canary") {
		t.Errorf("failed create: %v, stdout %q", err, stdout.String())
	}
	if err := handOverSecret(context.Background(), &fakeCreator{}, "", &stdout, func(io.Writer) error { return nil }); err == nil {
		t.Error("an issue without a hand-over Secret name passed")
	}
}

func TestBreakGlassIssueNeedsTheHandoverSecretName(t *testing.T) {
	l := newJobLab(t)
	code, out, errOut := l.run("break-glass-issue", "--account=keycloak")
	if code != 1 || !strings.Contains(errOut, "--handover-secret") || !strings.Contains(out, "changes: 0") {
		t.Errorf("exit %d stdout %q stderr %q", code, out, errOut)
	}
}

// The sso job creates the token Secrets of the Argo Workflows SSO account
// officina-admin-rotation and of the secret rotation's workflow executor
// officina-secret-rotation, even when the identity provider is down.
func TestSSOJobCreatesTheAccountTokens(t *testing.T) {
	l := newJobLab(t)
	l.run("sso", "--admin-email=admin@example.org", "--admin-name=Lab Administrator")
	want := []string{"officina-admin-rotation", "officina-secret-rotation"}
	if len(l.posts) != len(want) {
		t.Fatalf("posts %d, want the token Secrets of %v", len(l.posts), want)
	}
	for i, account := range want {
		var s struct {
			Type     string `json:"type"`
			Metadata struct {
				Name        string            `json:"name"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(l.posts[i], &s); err != nil {
			t.Fatal(err)
		}
		if s.Type != "kubernetes.io/service-account-token" || s.Metadata.Name != account+".service-account-token" ||
			s.Metadata.Annotations["kubernetes.io/service-account.name"] != account {
			t.Errorf("token Secret %d %+v, want the one of %s", i, s, account)
		}
	}
}
