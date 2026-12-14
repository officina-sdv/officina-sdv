// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Command fixture has no lint finding.
package main

import (
	"fmt"
	"os"
)

func main() {
	if err := os.Remove("officina-lint-fixture.tmp"); err != nil {
		fmt.Println("nothing to remove")
	}
}
