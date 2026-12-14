// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Command bakeprobe prints the baked binary hash; the build information test
// builds it with different baked values.
package main

import (
	"fmt"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
)

func main() {
	fmt.Println(buildinfo.Baked().BinarySHA256)
}
