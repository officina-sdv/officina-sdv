// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Kueue's visibility API delegates authentication: stage 3 binds the
// built-in Role extension-apiserver-authentication-reader in kube-system to
// Kueue's service account, because kube-system is not a destination of the
// platform's GitOps project.
func TestStage3BindsKueueVisibilityAuthReader(t *testing.T) {
	data, err := os.ReadFile("../../tofu/stage3-foundation/kueue-visibility.tf")
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	res := regexp.MustCompile(`(?s)resource "kubernetes_role_binding_v1" "kueue_visibility_auth_reader" \{(.*?)\n\}`).FindStringSubmatch(s)
	if res == nil {
		t.Fatal("no RoleBinding kueue_visibility_auth_reader in stage 3")
	}
	body := res[1]
	for _, want := range []string{
		`namespace = "kube-system"`,
		`kind      = "Role"`,
		`name      = "extension-apiserver-authentication-reader"`,
		`kind      = "ServiceAccount"`,
		`name      = "kueue-controller-manager"`,
		`namespace = "kueue-system"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("RoleBinding lacks %s", want)
		}
	}
	if !strings.Contains(body, "var.install_gitops") {
		t.Error("the RoleBinding is not created with the GitOps releases")
	}
}
