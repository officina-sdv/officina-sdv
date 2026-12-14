// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package confkit_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
)

const browserPrompt = "Performing authorization_code flow login: https://keycloak.lab1.example.org/realms/officina/protocol/openid-connect/auth?client_id=argo-cd-cli&state=x"

// An authorization-code sign-in a documented command starts (the Argo CD
// CLI's browser flow) is completed by the lab's browser sign-in helper as the
// scenario's user.
func TestRunDocumentedCompletesTheBrowserSignIn(t *testing.T) {
	lab, _ := docsLab(t, `echo "Opening system default browser for authentication"; echo "`+browserPrompt+`"; sleep 0.2; echo "logged in successfully"`)
	var got []string
	lab.BrowserSignIn = func(_ context.Context, user, url string) error {
		got = []string{user, url}
		return nil
	}
	res, err := lab.RunDocumented(context.Background(), "argocd login argocd.<zone> --sso --grpc-web", confkit.DocsInput{User: confkit.UserViewer})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != confkit.UserViewer || !strings.HasPrefix(got[1], "https://keycloak.lab1.example.org/") {
		t.Errorf("browser sign-in %q", got)
	}
	if !strings.Contains(string(res.Stdout), "logged in successfully") {
		t.Errorf("output %q", res.Stdout)
	}
}

// Without a browser sign-in helper the command stops at the prompt and the
// lab is reported unreachable.
func TestRunDocumentedWithoutBrowserHelper(t *testing.T) {
	lab, _ := docsLab(t, `echo "`+browserPrompt+`"; sleep 30`)
	start := time.Now()
	_, err := lab.RunDocumented(context.Background(), "argocd login argocd.<zone> --sso --grpc-web", confkit.DocsInput{User: confkit.UserViewer})
	var ue *checks.UnreachableError
	if !errors.As(err, &ue) || time.Since(start) > 10*time.Second {
		t.Errorf("error %v after %s, want unreachable at once", err, time.Since(start))
	}
}
