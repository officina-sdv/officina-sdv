// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package checks_test

import (
	"context"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

func noPrep(context.Context, *checks.Env) (map[string]string, func(), error) {
	return map[string]string{"prepared": "yes"}, func() {}, nil
}

// A check has at most one preparation, under its public name.
func TestPreparationRegistration(t *testing.T) {
	r := checks.NewRegistry()
	if err := r.RegisterPreparation("conf.docs-commands", noPrep); err != nil {
		t.Fatal(err)
	}
	if err := r.RegisterPreparation("conf.docs-commands", noPrep); err == nil {
		t.Error("a second preparation of the same check was accepted")
	}
	for _, bad := range []string{"docs-commands", "conf.Docs", ""} {
		if err := r.RegisterPreparation(bad, noPrep); err == nil {
			t.Errorf("preparation of %q accepted", bad)
		}
	}
	if err := r.RegisterPreparation("conf.other", nil); err == nil {
		t.Error("a preparation without a function was accepted")
	}
	fn, ok := r.Preparation("conf.docs-commands")
	if !ok || fn == nil {
		t.Fatal("registered preparation not found")
	}
	opts, cleanup, err := fn(context.Background(), &checks.Env{})
	if err != nil || opts["prepared"] != "yes" || cleanup == nil {
		t.Errorf("preparation returned %v, %v", opts, err)
	}
	if _, ok := r.Preparation("conf.unknown"); ok {
		t.Error("a check without a preparation has one")
	}
}
