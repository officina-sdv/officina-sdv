// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"testing"
)

// TestMain points the deployer's profile directory and bootstrap exception
// list at the repository's for every test: the image's share directory does
// not exist in a test.
func TestMain(m *testing.M) {
	profilesDir = "../../../charts/officina-sdv/profiles"
	bootstrapExceptionsFile = "../../../charts/officina-sdv/bootstrap-exceptions.yaml"
	os.Exit(m.Run())
}
