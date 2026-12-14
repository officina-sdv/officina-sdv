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

// bracketed returns the text from open (an index of "[") to its matching "]".
func bracketed(s string, open int) string {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return s[open : i+1]
			}
		}
	}
	return s[open:]
}

// The namespace module names each NetworkPolicy after its rule, ingress and
// egress alike, so a rule name used in both lists of one namespace makes
// two policies of the same name and OpenTofu stops with "already exists".
// Every call of the module keeps its policy names unique.
func TestNamespaceModulePolicyNamesAreUnique(t *testing.T) {
	root := "../../../../bootloader/tofu"
	module := regexp.MustCompile(`(?s)module "([^"]+)" \{(.*?)\n\}`)
	list := regexp.MustCompile(`(ingress|egress)_rules\s*=\s*\[`)
	ruleName := regexp.MustCompile(`(?m)^\s*name\s*=\s*"([^"]+)"`)
	fixed := map[string]string{"default-deny": "module", "allow-dns-egress": "module", "allow-apiserver-egress": "module"}
	calls := 0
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
		for _, m := range module.FindAllStringSubmatch(string(data), -1) {
			body := m[2]
			if !strings.Contains(body, "modules/namespace") {
				continue
			}
			calls++
			seen := map[string]string{}
			for k, v := range fixed {
				seen[k] = v
			}
			for _, loc := range list.FindAllStringSubmatchIndex(body, -1) {
				kind := body[loc[2]:loc[3]]
				for _, n := range ruleName.FindAllStringSubmatch(bracketed(body, loc[1]-1), -1) {
					if prev, ok := seen[n[1]]; ok {
						t.Errorf("%s: module %s: policy name %q of an %s rule is already used by %s", p, m[1], n[1], kind, prev)
						continue
					}
					seen[n[1]] = "an " + kind + " rule"
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls == 0 {
		t.Fatal("no call of the namespace module found")
	}
}
