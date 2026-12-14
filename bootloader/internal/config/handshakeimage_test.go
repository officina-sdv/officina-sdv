// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
)

const testHandshake = "127.0.0.1:5077/officina-sdv/officina-handshake@sha256:" +
	"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// withConformance returns the existing-cluster test lab with another
// conformance section.
func withConformance(t *testing.T, section string) []byte {
	t.Helper()
	base := string(readFile(t, filepath.Join(testdata, "valid", "lab-existing-cluster.yaml")))
	if !strings.Contains(base, "conformance: {enabled: true}") {
		t.Fatal("fixture changed")
	}
	return []byte(strings.Replace(base, "conformance: {enabled: true}", section, 1))
}

// A test lab may pin a test-only officina-handshake image by digest, used
// while the component lock has no released one.
func TestConformanceHandshakeImageIsRead(t *testing.T) {
	cfg, err := config.Load(withConformance(t, "conformance: {enabled: true, handshakeImage: \""+testHandshake+"\"}"), defaults)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Conformance.HandshakeImage != testHandshake {
		t.Errorf("conformance.handshakeImage %q", cfg.Conformance.HandshakeImage)
	}
}

// It is refused on a lab that is not a test lab, and when it does not name
// a repository by digest.
func TestConformanceHandshakeImageRefusals(t *testing.T) {
	for name, section := range map[string]string{
		"not a test lab": "conformance: {enabled: false, handshakeImage: \"" + testHandshake + "\"}",
		"a tag":          "conformance: {enabled: true, handshakeImage: \"127.0.0.1:5077/officina-sdv/officina-handshake:latest\"}",
		"no repository":  "conformance: {enabled: true, handshakeImage: \"sha256:aaaa\"}",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := config.Load(withConformance(t, section), defaults)
			var ve *config.ValidationError
			if !errors.As(err, &ve) || ve.ExitCode() != 2 {
				t.Fatalf("error %v, want a validation error with exit 2", err)
			}
			found := false
			for _, e := range ve.Errors {
				found = found || strings.HasPrefix(e.Field, "conformance")
			}
			if !found {
				t.Errorf("errors %+v name no conformance field", ve.Errors)
			}
		})
	}
}
