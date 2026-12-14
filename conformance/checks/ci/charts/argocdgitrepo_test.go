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

// Argo CD applies its TLS certificates only to repositories it knows: for an
// unknown repository git fetch verifies against the system roots, so a lab's
// own Git server is refused. A Git host in the lab's zone therefore also gets
// a repository entry with name, type and URL only, and no credential; a
// public Git host gets none.
func TestArgoCDKnowsTheLabZoneGitRepositoryWithoutCredential(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRootDir, "bootloader/tofu/stage3-foundation/argocd.tf"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	repo := regexp.MustCompile(`(?s)argocd_git_repository\s*=\s*\{(.*?)\n  \}`).FindStringSubmatch(s)
	if repo == nil {
		t.Fatal("argocd.tf has no local argocd_git_repository")
	}
	if !strings.Contains(repo[1], `endswith(local.git_host, ".${var.dns_zone}")`) {
		t.Errorf("argocd_git_repository is not limited to a Git host in the lab zone:\n%s", repo[1])
	}
	for _, k := range regexp.MustCompile(`(?m)^\s*([a-zA-Z]+)\s*=`).FindAllStringSubmatch(repo[1], -1) {
		if k[1] != "name" && k[1] != "type" && k[1] != "url" {
			t.Errorf("repository entry sets %s; want name, type and url only", k[1])
		}
	}
	if !regexp.MustCompile(`repositories\s*=\s*local\.argocd_git_repository`).MatchString(s) {
		t.Error("Argo CD's repositories are not local.argocd_git_repository")
	}
}
