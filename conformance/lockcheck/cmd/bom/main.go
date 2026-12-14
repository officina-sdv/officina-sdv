// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Command bom writes the bill of materials of docs/bom/ from the component
// lock, the licence approvals and the deployer image's package list (see
// lockcheck.GenerateBOM). ci.lockcheck fails when the committed files are not
// the ones this command writes.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/officina-sdv/officina-sdv/conformance/lockcheck"
)

type input struct {
	lock, approvals string
	// root resolves the SBOM paths of the lock and the package list.
	root string
}

func main() {
	var in input
	var out string
	flag.StringVar(&in.lock, "lock", lockcheck.LockFile, "component lock")
	flag.StringVar(&in.approvals, "approvals", lockcheck.ApprovalsFile, "licence approvals")
	flag.StringVar(&out, "out", lockcheck.BOMDir, "output directory")
	flag.StringVar(&in.root, "root", ".", "repository root")
	flag.Parse()
	files, err := generate(in)
	if err == nil {
		err = write(out, files)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "bom: %v\n", err)
		os.Exit(1)
	}
}

func generate(in input) (map[string][]byte, error) {
	return lockcheck.GenerateBOM(lockcheck.BOMInput{LockPath: in.lock, ApprovalsPath: in.approvals, Root: in.root,
		PackageList: filepath.Join(in.root, filepath.FromSlash(lockcheck.DeployerPackages)),
		Inventory:   filepath.Join(in.root, filepath.FromSlash(lockcheck.Inventory))})
}

func write(dir string, files map[string][]byte) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}
