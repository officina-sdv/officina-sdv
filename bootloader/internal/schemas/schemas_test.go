// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package schemas_test

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/schemas"
)

// testdata is the fixture tree of the repository, relative to this package.
const testdata = "../../../conformance/testdata"

var allSchemas = []string{
	"lab-config",
	"components-lock",
	"bootstrap-exceptions",
	"vulnerability-exceptions",
	"licence-approvals",
	"managed-secrets",
	"evidence-record",
	"conformance-run",
	"audit-event",
}

// expectations is the format of conformance/testdata/expected-validation.yaml.
type expectations struct {
	// Fixtures lists every schema document under conformance/testdata/ with the
	// schema it is validated against and the expected outcome.
	Fixtures []struct {
		Path   string `json:"path"`
		Schema string `json:"schema"`
		Valid  bool   `json:"valid"`
	} `json:"fixtures"`
	// Unchecked lists files under conformance/testdata/ that are not schema
	// documents (expected-result tables, rendered manifests, SBOMs, ...).
	// A pattern ending in "/**" matches everything below that directory.
	Unchecked []string `json:"unchecked"`
}

func TestEverySchemaCompiles(t *testing.T) {
	names := schemas.Names()
	sort.Strings(names)
	want := append([]string(nil), allSchemas...)
	sort.Strings(want)
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("schemas: got %v, want %v", names, want)
	}
	for _, name := range allSchemas {
		t.Run(name, func(t *testing.T) {
			if _, err := schemas.Compile(name); err != nil {
				t.Fatalf("compile %s: %v", name, err)
			}
			raw, err := schemas.Raw(name)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(raw, []byte(`"$schema": "https://json-schema.org/draft/2020-12/schema"`)) {
				t.Errorf("%s does not declare JSON Schema draft 2020-12", name)
			}
		})
	}
}

func TestUnknownSchemaIsAnError(t *testing.T) {
	if _, err := schemas.Compile("no-such-schema"); err == nil {
		t.Fatal("expected an error for an unknown schema")
	}
	if err := schemas.ValidateJSON("no-such-schema", []byte(`{}`)); err == nil {
		t.Fatal("expected an error for an unknown schema")
	}
}

func TestCheckResultDefinition(t *testing.T) {
	ok := []byte(`{"name":"smoke.evidence-worm","suite":"smoke","verdict":"pass",` +
		`"startedAt":"2026-10-30T10:00:00Z","endedAt":"2026-10-30T10:00:01Z"}`)
	if err := schemas.ValidateDefJSON("evidence-record", "checkResult", ok); err != nil {
		t.Fatalf("valid check result refused: %v", err)
	}
	bad := []byte(`{"name":"smoke.Evidence","suite":"smoke","verdict":"pass",` +
		`"startedAt":"2026-10-30T10:00:00Z","endedAt":"2026-10-30T10:00:01Z"}`)
	if err := schemas.ValidateDefJSON("evidence-record", "checkResult", bad); err == nil {
		t.Fatal("check result with an invalid name accepted")
	}
}

func TestValidationErrorsNameTheField(t *testing.T) {
	doc := []byte("apiVersion: bootloader.officina-sdv.github.io/v1alpha1\nkind: LabConfig\nlab: {name: Lab_1, dnsZone: lab.example.org}\n")
	err := schemas.ValidateYAML("lab-config", doc)
	if err == nil {
		t.Fatal("invalid lab name accepted")
	}
	var found bool
	for _, v := range schemas.Violations(err) {
		if v.Path == "/lab/name" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no violation names /lab/name: %v", err)
	}
}

func TestFixturesValidateAsExpected(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(testdata, "expected-validation.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var exp expectations
	if err := yaml.UnmarshalStrict(raw, &exp); err != nil {
		t.Fatalf("expected-validation.yaml: %v", err)
	}
	if len(exp.Fixtures) == 0 {
		t.Fatal("expected-validation.yaml lists no fixtures")
	}

	listed := map[string]bool{}
	perSchema := map[string]int{}
	for _, f := range exp.Fixtures {
		listed[f.Path] = true
		perSchema[f.Schema]++
		t.Run(f.Path, func(t *testing.T) {
			if err := validateFixture(filepath.Join(testdata, filepath.FromSlash(f.Path)), f.Schema); f.Valid && err != nil {
				t.Errorf("expected valid against %s: %v", f.Schema, err)
			} else if !f.Valid && err == nil {
				t.Errorf("expected invalid against %s, but it validates", f.Schema)
			}
		})
	}
	for _, name := range allSchemas {
		if perSchema[name] == 0 {
			t.Errorf("no fixture is validated against %s", name)
		}
	}

	// Every schema-shaped file under testdata must be listed or explicitly unchecked.
	err = filepath.WalkDir(testdata, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(testdata, p)
		rel = filepath.ToSlash(rel)
		switch path.Ext(rel) {
		case ".yaml", ".yml", ".json", ".ndjson":
		default:
			return nil
		}
		if rel == "expected-validation.yaml" || listed[rel] || matchesAny(exp.Unchecked, rel) {
			return nil
		}
		t.Errorf("%s is neither listed nor unchecked in expected-validation.yaml", rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// validateFixture validates a YAML, JSON or NDJSON fixture. Every line of an
// NDJSON file must validate for the file to be valid.
func validateFixture(p, schema string) error {
	data, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	switch path.Ext(p) {
	case ".ndjson":
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			if err := schemas.ValidateJSON(schema, line); err != nil {
				return err
			}
		}
		return sc.Err()
	case ".json":
		return schemas.ValidateJSON(schema, data)
	default:
		return schemas.ValidateYAML(schema, data)
	}
}

func matchesAny(patterns []string, rel string) bool {
	for _, p := range patterns {
		if prefix, ok := strings.CutSuffix(p, "/**"); ok {
			if strings.HasPrefix(rel, prefix+"/") {
				return true
			}
			continue
		}
		if ok, _ := path.Match(p, rel); ok {
			return true
		}
	}
	return false
}
