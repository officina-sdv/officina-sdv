// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
)

// A lab is not a test lab unless its configuration says so.
func TestConformanceDisabledByDefault(t *testing.T) {
	cfg, err := config.Load(readFile(t, filepath.Join(testdata, "valid", "lab.yaml")), defaults)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Conformance.Enabled {
		t.Error("conformance.enabled defaults to true, want false")
	}
}

func TestConformanceEnabledIsRead(t *testing.T) {
	cfg, err := config.Load(readFile(t, filepath.Join(testdata, "valid", "test-lab.yaml")), defaults)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Conformance.Enabled {
		t.Error("conformance.enabled: true was not read")
	}
}

func TestConformanceEnabledMustBeBoolean(t *testing.T) {
	_, err := config.Load(readFile(t, filepath.Join(testdata, "invalid", "conformance-not-boolean.yaml")), defaults)
	var ve *config.ValidationError
	if !errors.As(err, &ve) || ve.ExitCode() != 2 {
		t.Fatalf("error %v, want a validation error with exit 2", err)
	}
	if len(ve.Errors) != 1 || ve.Errors[0].Field != "conformance.enabled" || ve.Errors[0].Reason != "must be true or false" {
		t.Fatalf("errors %+v, want conformance.enabled: must be true or false", ve.Errors)
	}
	cfg := config.Config{}
	if cfg.Conformance != (config.Conformance{}) {
		t.Error("the zero configuration is a test lab")
	}
}
