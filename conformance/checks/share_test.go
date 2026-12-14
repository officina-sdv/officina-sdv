// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package checks_test

import (
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// The run share hands values from one check to a later one; a value read
// back is a copy, and a nil share holds nothing.
func TestShare(t *testing.T) {
	s := checks.NewShare()
	v := []byte("token")
	s.Put(checks.ShareSmokeToken("officina-auditor"), v)
	v[0] = 'X'
	got, ok := s.Get("smoke-token/officina-auditor")
	if !ok || string(got) != "token" {
		t.Fatalf("got %q, %t", got, ok)
	}
	got[0] = 'Y'
	if again, _ := s.Get(checks.ShareSmokeToken("officina-auditor")); string(again) != "token" {
		t.Errorf("the share was changed through a returned value: %q", again)
	}
	if _, ok := s.Get(checks.ShareArgoCDToken); ok {
		t.Error("an item nobody put is there")
	}
	var none *checks.Share
	none.Put("x", []byte("y"))
	if _, ok := none.Get("x"); ok {
		t.Error("a nil share holds a value")
	}
	for name, want := range map[string]string{
		checks.ShareSmokeUsername("officina-integrator"): "smoke-username/officina-integrator",
		checks.ShareHarborCLISecret:                      "harbor-cli-secret/officina-integrator",
		checks.ShareArgoCDToken:                          "argocd-token/officina-viewer",
	} {
		if name != want {
			t.Errorf("item name %q, want %q", name, want)
		}
	}
}
