// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A test lab's own Git server (git.<zone>) has a certificate from the lab
// CA. Argo CD trusts the lab CA for the Git host only when that host is in
// the lab's zone, and adds no Git credential; a public Git host keeps the
// system roots only.
func TestArgoCDTrustsTheLabCAOnlyForAGitHostInTheLabZone(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRootDir, "bootloader/tofu/stage3-foundation/argocd.tf"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	trust := regexp.MustCompile(`(?m)^\s*argocd_git_trust\s*=\s*(.+)$`).FindStringSubmatch(s)
	if trust == nil {
		t.Fatal("argocd.tf has no local argocd_git_trust")
	}
	for _, want := range []string{`endswith(local.git_host, ".${var.dns_zone}")`, `var.lab_ca_certificate`} {
		if !strings.Contains(trust[1], want) {
			t.Errorf("argocd_git_trust %q lacks %s", trust[1], want)
		}
	}
	if !regexp.MustCompile(`(?m)^\s*git_host\s*=\s*.*var\.git_url`).MatchString(s) {
		t.Error("argocd.tf does not take git_host from var.git_url")
	}
	if !regexp.MustCompile(`tls\s*=\s*\{\s*certificates\s*=\s*local\.argocd_git_trust\s*\}`).MatchString(s) {
		t.Error("Argo CD's TLS certificates are not local.argocd_git_trust")
	}
	for _, banned := range []string{"credentialTemplates", "repository.credentials", "password", "username", "sshPrivateKey",
		"bearerToken", "tlsClientCertKey", "githubApp"} {
		if strings.Contains(s, banned) {
			t.Errorf("argocd.tf sets %s: Argo CD has no Git credential", banned)
		}
	}
}
