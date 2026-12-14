// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package spdx_test

// The Makefile target of this check is the command form documented in
// docs/contributing.md:
//
//officina:docs-command ci.spdx make spdx

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/spdx"
)

const (
	goHeader   = "// SPDX-FileCopyrightText: 2026 The Officina SDV Authors\n// SPDX-License-Identifier: Apache-2.0\n\n"
	yamlHeader = "# SPDX-FileCopyrightText: 2026 The Officina SDV Authors\n# SPDX-License-Identifier: Apache-2.0\n"
	pngBytes   = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
)

// reuseToml holds exactly the annotations the repository uses.
const reuseToml = yamlHeader + `version = 1

[[annotations]]
path = [
  "conformance/testdata/**/*.json",
  "conformance/testdata/**/*.ndjson",
  "conformance/testdata/export/**",
  "docs/images/**/*.png",
  "bootloader/tofu/**/.terraform.lock.hcl",
  "charts/officina-sdv/sbom/*.spdx.json",
  "go.sum",
]
precedence = "aggregate"
SPDX-FileCopyrightText = "2026 The Officina SDV Authors"
SPDX-License-Identifier = "Apache-2.0"
`

// repo builds a temporary Git repository. tracked files are added to the
// index; untracked files are only written.
func repo(t *testing.T, tracked, untracked map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	write := func(files map[string]string) {
		for p, content := range files {
			full := filepath.Join(dir, filepath.FromSlash(p))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	write(tracked)
	if len(tracked) > 0 {
		git("add", "-A")
	}
	write(untracked)
	return dir
}

func scan(t *testing.T, root string, includeUntracked bool) map[string]string {
	t.Helper()
	findings, err := spdx.Scan(root, spdx.Options{IncludeUntracked: includeUntracked})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	out := map[string]string{}
	for _, f := range findings {
		out[f.Path] = f.Reason
	}
	return out
}

func TestHeaderInComments(t *testing.T) {
	root := repo(t, map[string]string{
		"good.go":          goHeader + "package x\n",
		"no-licence.go":    "// SPDX-FileCopyrightText: 2026 The Officina SDV Authors\n\npackage x\n",
		"no-copyright.go":  "// SPDX-License-Identifier: Apache-2.0\n\npackage x\n",
		"other-licence.go": "// SPDX-FileCopyrightText: 2026 The Officina SDV Authors\n// SPDX-License-Identifier: MIT\n\npackage x\n",
		"conf.yaml":        yamlHeader + "a: 1\n",
		"bare.yaml":        "a: 1\n",
		"Makefile":         yamlHeader + "all:\n",
		"doc.md":           "<!-- SPDX-FileCopyrightText: 2026 The Officina SDV Authors -->\n<!-- SPDX-License-Identifier: Apache-2.0 -->\n\n# Doc\n",
		"image.svg":        "<!-- SPDX-FileCopyrightText: 2026 The Officina SDV Authors -->\n<!-- SPDX-License-Identifier: Apache-2.0 -->\n<svg/>\n",
		"bare.svg":         "<svg/>\n",
		"LICENSE":          "Apache License\nVersion 2.0\n",
		"NOTICE":           "Officina SDV\n",
		"docs/LICENSE":     "Apache License\n",
		"conformance/x.sh": "#!/bin/sh\n" + yamlHeader + "true\n",
		"README.md":        "<!-- Copyright (c) 2026 The Officina SDV Authors\n\nLicensed under the Apache License.\n\nSPDX-License-Identifier: Apache-2.0 -->\n\n# Readme\n",
	}, nil)
	got := scan(t, root, false)
	for _, p := range []string{"good.go", "conf.yaml", "Makefile", "doc.md", "image.svg", "LICENSE", "conformance/x.sh", "README.md"} {
		if r, bad := got[p]; bad {
			t.Errorf("%s: unexpected finding %q", p, r)
		}
	}
	for _, p := range []string{"no-licence.go", "no-copyright.go", "other-licence.go", "bare.yaml", "bare.svg", "NOTICE", "docs/LICENSE"} {
		if _, bad := got[p]; !bad {
			t.Errorf("%s: expected a finding", p)
		}
	}
}

func TestJSONSchemaComment(t *testing.T) {
	root := repo(t, map[string]string{
		"bootloader/internal/schemas/a.schema.json": `{
  "$comment": "SPDX-License-Identifier: Apache-2.0. Copyright The Officina SDV Authors.",
  "$schema": "https://json-schema.org/draft/2020-12/schema"
}
`,
		"bootloader/internal/schemas/nested.schema.json": `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "properties": {"x": {"$comment": "SPDX-License-Identifier: Apache-2.0. Copyright The Officina SDV Authors."}}
}
`,
		"bootloader/internal/schemas/none.schema.json": `{"$schema": "https://json-schema.org/draft/2020-12/schema"}` + "\n",
		"data/plain.json": `{"a": 1}` + "\n",
	}, nil)
	got := scan(t, root, false)
	if r, bad := got["bootloader/internal/schemas/a.schema.json"]; bad {
		t.Errorf("schema with top-level $comment: unexpected finding %q", r)
	}
	for _, p := range []string{
		"bootloader/internal/schemas/nested.schema.json", // $comment not at the top level
		"bootloader/internal/schemas/none.schema.json",
		"data/plain.json", // covered by neither a header nor an annotation
	} {
		if _, bad := got[p]; !bad {
			t.Errorf("%s: expected a finding", p)
		}
	}
}

// annotated holds one file per annotation of REUSE.toml.
var annotated = map[string]string{
	"conformance/testdata/records/evidence-valid.json":                       `{"a": 1}` + "\n",
	"conformance/testdata/records/audit-valid.ndjson":                        `{"a": 1}` + "\n",
	"conformance/testdata/export/complete/records/lab1/2026/10/01ABC/object": "data\n",
	"conformance/testdata/export/complete/MANIFEST.sha256":                   "0000  object\n",
	"conformance/testdata/export/complete/records/lab1/2026/10/01ABC.sha256": "0000\n",
	"docs/images/brand/logo.png":                                             pngBytes,
	"bootloader/tofu/stage2-cluster-infra/.terraform.lock.hcl":               "provider \"x\" {}\n",
	"charts/officina-sdv/sbom/cilium.spdx.json":                              `{"spdxVersion": "SPDX-2.3"}` + "\n",
	"go.sum": "example.com/x v1.0.0 h1:abc=\n",
}

func TestAnnotationsCoverFilesWithoutHeader(t *testing.T) {
	files := map[string]string{"REUSE.toml": reuseToml}
	for p, c := range annotated {
		files[p] = c
	}
	// Files next to annotated paths that are not covered themselves.
	files["charts/officina-sdv/sbom/index.yaml"] = "a: 1\n"
	files["charts/officina-sdv/sbom/nested/x.spdx.json"] = `{"spdxVersion": "SPDX-2.3"}` + "\n"
	files["go.mod"] = "module example.com/x\n"
	files["docs/images/brand/logo.jpg"] = "\xff\xd8\xff"
	files["conformance/testdata/config/valid/lab.yaml"] = "a: 1\n"
	root := repo(t, files, nil)
	got := scan(t, root, false)
	for p := range annotated {
		if r, bad := got[p]; bad {
			t.Errorf("%s: annotated, unexpected finding %q", p, r)
		}
	}
	if r, bad := got["REUSE.toml"]; bad {
		t.Errorf("REUSE.toml: unexpected finding %q", r)
	}
	for _, p := range []string{
		"charts/officina-sdv/sbom/index.yaml",
		"charts/officina-sdv/sbom/nested/x.spdx.json",
		"go.mod",
		"docs/images/brand/logo.jpg",
		"conformance/testdata/config/valid/lab.yaml",
	} {
		if _, bad := got[p]; !bad {
			t.Errorf("%s: next to an annotated path without a header, expected a finding", p)
		}
	}
}

func TestAnnotatedPathsFailWithoutAnnotation(t *testing.T) {
	for p, c := range annotated {
		t.Run(p, func(t *testing.T) {
			root := repo(t, map[string]string{p: c}, nil)
			if _, bad := scan(t, root, false)[p]; !bad {
				t.Errorf("%s: no REUSE.toml, expected a finding", p)
			}
		})
	}
}

func TestAnnotationNeedsLicenceAndCopyright(t *testing.T) {
	wrongLicence := strings.Replace(reuseToml, `SPDX-License-Identifier = "Apache-2.0"`, `SPDX-License-Identifier = "MIT"`, 1)
	wrongCopyright := strings.Replace(reuseToml, `"2026 The Officina SDV Authors"`, `"2026 Someone Else"`, 1)
	for name, toml := range map[string]string{"licence": wrongLicence, "copyright": wrongCopyright} {
		t.Run(name, func(t *testing.T) {
			root := repo(t, map[string]string{
				"REUSE.toml": toml,
				"go.sum":     "example.com/x v1.0.0 h1:abc=\n",
			}, nil)
			if _, bad := scan(t, root, false)["go.sum"]; !bad {
				t.Errorf("annotation with the wrong %s accepted", name)
			}
		})
	}
}

func TestInvalidReuseTomlIsAnError(t *testing.T) {
	valid := repo(t, map[string]string{"REUSE.toml": reuseToml, "a.go": goHeader + "package a\n"}, nil)
	if _, err := spdx.Scan(valid, spdx.Options{}); err != nil {
		t.Fatalf("valid REUSE.toml refused: %v", err)
	}
	root := repo(t, map[string]string{"REUSE.toml": yamlHeader + "version = [\n", "a.go": goHeader + "package a\n"}, nil)
	if _, err := spdx.Scan(root, spdx.Options{}); err == nil {
		t.Fatal("invalid REUSE.toml accepted")
	}
}

func TestUntrackedFiles(t *testing.T) {
	root := repo(t,
		map[string]string{"a.go": goHeader + "package a\n", ".gitignore": yamlHeader + "ignored.txt\n"},
		map[string]string{"scratch.go": "package a\n", "ignored.txt": "x\n"})
	if got := scan(t, root, false); len(got) != 0 {
		t.Errorf("untracked files checked by default: %v", got)
	}
	got := scan(t, root, true)
	if _, bad := got["scratch.go"]; !bad {
		t.Error("include-untracked: scratch.go not reported")
	}
	if _, bad := got["ignored.txt"]; bad {
		t.Error("include-untracked: ignored file reported")
	}
}

func TestOwnSourcesComply(t *testing.T) {
	for _, name := range []string{"spdx.go", "spdx_test.go", "header.txt"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		s := string(data)
		if !strings.Contains(s, "SPDX-License-Identifier: Apache-2.0") || !strings.Contains(s, "The Officina SDV Authors") {
			t.Errorf("%s lacks the header", name)
		}
	}
}

func TestRegisteredCheck(t *testing.T) {
	c, ok := checks.Default.Lookup("ci.spdx")
	if !ok {
		t.Fatal("ci.spdx is not registered")
	}
	if c.Suite != checks.SuiteOffline {
		t.Fatalf("suite: %s", c.Suite)
	}
	good := repo(t, map[string]string{"a.go": goHeader + "package a\n", "LICENSE": "Apache\n"}, nil)
	r := checks.Execute(context.Background(), c, &checks.Env{RepoRoot: good})
	if r.Verdict != checks.Pass {
		t.Fatalf("clean repository: verdict %s %v", r.Verdict, r.Observations)
	}
	bad := repo(t, map[string]string{"a.go": "package a\n"}, nil)
	r = checks.Execute(context.Background(), c, &checks.Env{RepoRoot: bad})
	if r.Verdict != checks.Fail {
		t.Fatalf("repository with a bare file: verdict %s", r.Verdict)
	}
	files, _ := r.Details["files"].([]spdx.Finding)
	if len(files) != 1 || files[0].Path != "a.go" {
		t.Fatalf("details.files: %#v", r.Details["files"])
	}
	untracked := repo(t, map[string]string{"a.go": goHeader + "package a\n"}, map[string]string{"b.go": "package a\n"})
	r = checks.Execute(context.Background(), c, &checks.Env{RepoRoot: untracked, Options: map[string]string{"include-untracked": "true"}})
	if r.Verdict != checks.Fail {
		t.Fatalf("include-untracked: verdict %s", r.Verdict)
	}
}
