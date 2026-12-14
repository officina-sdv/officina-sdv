// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A Helm install that fails (for example its wait times out) leaves a
// release with status failed, and OpenTofu does not record the resource.
// The next apply then installs it again and Helm refuses the name, so the
// stage can never be resumed. Every Helm release of the deployer's modules
// sets replace, which lets an install reuse only the name of a failed or
// uninstalled release.
func TestDeployerHelmReleasesReplaceAFailedRelease(t *testing.T) {
	root := "../../../../bootloader/tofu"
	block := regexp.MustCompile(`(?s)resource "helm_release" "([^"]+)" \{(.*?)\n\}`)
	replace := regexp.MustCompile(`(?m)^\s*replace\s*=\s*true\s*(#.*)?$`)
	n := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".terraform" {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".tf") {
			return nil
		}
		data, err := os.ReadFile(p) //nolint:gosec // a module file of the checkout
		if err != nil {
			return err
		}
		for _, m := range block.FindAllStringSubmatch(string(data), -1) {
			n++
			if !replace.MatchString(m[2]) {
				t.Errorf("%s: helm_release %s does not set replace = true", p, m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no helm_release found in the deployer's modules")
	}
}
