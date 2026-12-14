// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package schemas_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/schemas"
)

func TestValidationErrorsNameEveryViolation(t *testing.T) {
	err := schemas.ValidateYAML("lab-config", []byte("apiVersion: wrong\nkind: LabConfig\n"))
	var ve *schemas.ValidationError
	if !errors.As(err, &ve) || ve.Schema != "lab-config" || len(ve.Violations) == 0 {
		t.Fatalf("invalid configuration: %v", err)
	}
	msg := err.Error()
	if !strings.HasPrefix(msg, "does not match lab-config: ") {
		t.Errorf("message %q", msg)
	}
	if v := schemas.Violations(err); len(v) != len(ve.Violations) {
		t.Errorf("violations %v", v)
	}
	if schemas.Violations(errors.New("other")) != nil {
		t.Error("an unrelated error carries violations")
	}
	if s := (schemas.Violation{Message: "required"}).String(); s != "/: required" {
		t.Errorf("root violation %q", s)
	}
}

func TestDecodeAndLookupErrors(t *testing.T) {
	if err := schemas.ValidateJSON("lab-config", []byte("{")); err == nil || !strings.Contains(err.Error(), "invalid JSON") {
		t.Errorf("invalid JSON: %v", err)
	}
	if err := schemas.ValidateYAML("lab-config", []byte("a: 1\na: 2\n")); err == nil || !strings.Contains(err.Error(), "invalid YAML") {
		t.Errorf("duplicate keys: %v", err)
	}
	if err := schemas.ValidateDefJSON("evidence-record", "checkResult", []byte("[")); err == nil {
		t.Error("invalid JSON passed")
	}
	if err := schemas.ValidateJSON("no-such-schema", []byte("{}")); err == nil || !strings.Contains(err.Error(), "unknown schema") {
		t.Errorf("unknown schema: %v", err)
	}
	if _, err := schemas.DecodeYAML([]byte("{")); err == nil {
		t.Error("invalid YAML decoded")
	}
	if _, err := schemas.Compile("no-such-schema"); err == nil {
		t.Error("an unknown schema compiled")
	}
	if err := schemas.ValidateDefJSON("evidence-record", "noSuchDefinition", []byte("{}")); err == nil {
		t.Error("an unknown definition compiled")
	}
}

func TestValidateDecodedValues(t *testing.T) {
	doc, err := schemas.DecodeJSON([]byte(`{"name": "smoke.cluster", "verdict": "pass"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.Validate("lab-config", doc); err == nil {
		t.Error("a check result is not a lab configuration")
	}
	num, err := schemas.DecodeJSON([]byte(`3`))
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.Validate("lab-config", num); err == nil {
		t.Error("a number is not a lab configuration")
	}
	for _, n := range schemas.Names() {
		raw, err := schemas.Raw(n)
		if err != nil || len(raw) == 0 {
			t.Errorf("%s: %v", n, err)
		}
	}
}
