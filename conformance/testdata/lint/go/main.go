// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Command fixture has exactly one golangci-lint finding: an unchecked error.
package main

import "os"

func main() {
	os.Remove("officina-lint-fixture.tmp")
}
