// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"bytes"
	"maps"
	"strings"
	"testing"
	"text/template"

	"github.com/Masterminds/sprig/v3"
)

func TestKeycloakDBConsumerTemplate(t *testing.T) {
	app := named(renderRootDocs(t), "Application", "databases")
	vals, _ := dig(app, "spec", "source", "helm", "valuesObject").(map[string]any)
	docs := renderChartDocs(t, "charts/platform/databases", "databases", "keycloak", vals)
	es := named(docs, "ExternalSecret", "keycloak-db")
	if es == nil {
		t.Fatal("missing consumer ExternalSecret")
	}
	// Execute the actual inner templates after Helm rendering and YAML decoding.
	// ESO uses strict missing-key evaluation; only the optional selector may default.
	templates := map[string]*template.Template{}
	for _, field := range []string{"username", "password"} {
		source, ok := dig(es, "spec", "target", "template", "data", field).(string)
		if !ok {
			t.Fatalf("missing %s template", field)
		}
		parsed, err := template.New(field).Option("missingkey=error").Funcs(template.FuncMap{
			"default": sprig.TxtFuncMap()["default"],
		}).Parse(source)
		if err != nil {
			t.Fatal(err)
		}
		templates[field] = parsed
	}
	const firstPassword = "fixture-first-{{ .activeRole }}-\"\\\n"
	const secondPassword = "fixture-second-{{ fail \"do not execute\" }}"
	for _, tc := range []struct {
		name     string
		selector string
		omit     string
		username string
		password string
		wantErr  string
	}{
		{name: "initial entry", username: "keycloak_a", password: firstPassword},
		{name: "explicit first role", selector: "keycloak_a", username: "keycloak_a", password: firstPassword},
		{name: "explicit second role", selector: "keycloak_b", username: "keycloak_b", password: secondPassword},
		{name: "empty selector", selector: "", omit: "none", username: "keycloak_a", password: firstPassword},
		{name: "first role after rotation", selector: "keycloak_a", omit: "keycloak_b", username: "keycloak_a", password: firstPassword},
		{name: "second role after rotation", selector: "keycloak_b", omit: "keycloak_a", username: "keycloak_b", password: secondPassword},
		{name: "initial required password missing", omit: "keycloak_a", username: "keycloak_a", wantErr: `map has no entry for key "keycloak_a"`},
		{name: "first required password missing", selector: "keycloak_a", omit: "keycloak_a", username: "keycloak_a", wantErr: `map has no entry for key "keycloak_a"`},
		{name: "second required password missing", selector: "keycloak_b", omit: "keycloak_b", username: "keycloak_b", wantErr: `map has no entry for key "keycloak_b"`},
		{name: "malformed password field names", omit: "both", username: "keycloak_a", wantErr: `map has no entry for key "keycloak_a"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := map[string]string{"keycloak_a": firstPassword, "keycloak_b": secondPassword}
			if tc.selector != "" || tc.omit == "none" {
				data["activeRole"] = tc.selector
			}
			delete(data, tc.omit)
			if tc.omit == "both" {
				data = map[string]string{"keycloak-a": firstPassword, "keycloak-b": secondPassword}
			}
			before := maps.Clone(data)
			for _, field := range []string{"username", "password"} {
				var out bytes.Buffer
				err := templates[field].Execute(&out, data)
				if field == "password" && tc.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Fatalf("%s: expected required-key error %q, got %v", field, tc.wantErr, err)
					}
					continue
				}
				if err != nil {
					t.Fatalf("%s: %v", field, err)
				}
				want := tc.username
				if field == "password" {
					want = tc.password
				}
				if out.String() != want {
					t.Errorf("%s does not match the selected credential", field)
				}
			}
			if !maps.Equal(data, before) {
				t.Error("template changed the source entry")
			}
		})
	}
}
