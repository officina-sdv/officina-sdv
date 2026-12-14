// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package identity_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
)

// Before the identity provider exists, the operator is the declared name,
// unverified, with the user that runs the deployer inside the container.
func TestBootstrapOperator(t *testing.T) {
	op, err := identity.Bootstrap("jdoe", "officina")
	if err != nil {
		t.Fatal(err)
	}
	want := identity.Operator{Username: "jdoe", Verified: false, OSUser: "officina", DeclaredName: "jdoe"}
	if !reflect.DeepEqual(op, want) {
		t.Fatalf("operator %+v, want %+v", op, want)
	}
	data, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	wantJSON := map[string]any{"username": "jdoe", "verified": false, "osUser": "officina", "declaredName": "jdoe"}
	if len(got) != len(wantJSON) {
		t.Errorf("JSON fields %v, want %v", got, wantJSON)
	}
	for k, v := range wantJSON {
		if got[k] != v {
			t.Errorf("JSON %s = %v, want %v", k, got[k], v)
		}
	}
}

func TestBootstrapOperatorRequiresDeclaredName(t *testing.T) {
	for _, declared := range []string{"", "   "} {
		if op, err := identity.Bootstrap(declared, "officina"); err == nil {
			t.Errorf("declared name %q accepted: %+v", declared, op)
		}
	}
	if op, err := identity.Bootstrap("jdoe", ""); err == nil {
		t.Errorf("empty OS user accepted: %+v", op)
	}
}

// A verified operator carries no OS user and no declared name.
func TestVerifiedOperatorJSON(t *testing.T) {
	data, err := json.Marshal(identity.Operator{Username: "jdoe", Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"username":"jdoe","verified":true}` {
		t.Errorf("JSON %s", data)
	}
}
