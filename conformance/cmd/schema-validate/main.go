// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Command schema-validate validates YAML, JSON or NDJSON files against one of
// the public schemas and prints one line per file.
//
//	go run ./conformance/cmd/schema-validate <schema> <file>...
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"github.com/officina-sdv/officina-sdv/bootloader/schemas"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintf(os.Stderr, "usage: schema-validate <schema> <file>...\nschemas: %v\n", schemas.Names())
		os.Exit(2)
	}
	schema := os.Args[1]
	status := 0
	for _, p := range os.Args[2:] {
		if err := validate(schema, p); err != nil {
			fmt.Printf("invalid %s: %v\n", p, err)
			status = 1
			continue
		}
		fmt.Printf("valid   %s\n", p)
	}
	os.Exit(status)
}

func validate(schema, p string) error {
	data, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	switch filepath.Ext(p) {
	case ".json":
		return schemas.ValidateJSON(schema, data)
	case ".ndjson":
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for n := 1; sc.Scan(); n++ {
			if line := bytes.TrimSpace(sc.Bytes()); len(line) > 0 {
				if err := schemas.ValidateJSON(schema, line); err != nil {
					return fmt.Errorf("line %d: %w", n, err)
				}
			}
		}
		return sc.Err()
	default:
		return schemas.ValidateYAML(schema, data)
	}
}
