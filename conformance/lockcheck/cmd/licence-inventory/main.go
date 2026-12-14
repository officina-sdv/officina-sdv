// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Command licence-inventory rewrites the snapshot list of the deployer's
// licence inventory (make licence-inventory): every package of
// bootloader/distribution-packages.txt with the licence of the deployer
// image's SPDX SBOM or, where the SBOM names none, of the package's Debian
// copyright file in the pinned snapshots of bootloader/Containerfile.
// Decompressing a package's data needs xz (or zstd) on PATH.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/officina-sdv/officina-sdv/conformance/lockcheck"
)

// containerfileArgs reads the defaults of the global ARGs of a Containerfile.
func containerfileArgs(path string) (map[string]string, error) {
	f, err := os.Open(path) //nolint:gosec // named on the command line
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(sc.Text(), "ARG "); ok {
			if k, v, ok := strings.Cut(rest, "="); ok {
				if _, seen := out[k]; !seen {
					out[k] = v
				}
			}
		}
	}
	return out, sc.Err()
}

func run() error {
	var in lockcheck.InventoryInput
	var containerfile, suite string
	flag.StringVar(&in.Inventory, "inventory", lockcheck.Inventory, "licence inventory to rewrite")
	flag.StringVar(&in.PackageList, "packages", lockcheck.DeployerPackages, "the deployer's package list")
	flag.StringVar(&in.SBOM, "sbom", "", "SPDX SBOM of the deployer image built from this commit (required)")
	flag.StringVar(&containerfile, "containerfile", "bootloader/Containerfile", "Containerfile that pins the snapshots")
	flag.StringVar(&suite, "suite", "trixie", "distribution suite")
	flag.StringVar(&in.Arch, "arch", "amd64", "architecture")
	flag.Parse()
	if in.SBOM == "" {
		return errors.New("--sbom is required: the SPDX SBOM of the deployer image built from this commit")
	}
	args, err := containerfileArgs(containerfile)
	if err != nil {
		return err
	}
	main, security := args["DISTRIBUTION_SNAPSHOT"], args["DISTRIBUTION_SECURITY_SNAPSHOT"]
	if main == "" {
		return fmt.Errorf("%s names no DISTRIBUTION_SNAPSHOT", containerfile)
	}
	in.Snapshots = []lockcheck.Snapshot{{URL: main, Suite: suite}}
	if security != "" {
		in.Snapshots = append(in.Snapshots, lockcheck.Snapshot{URL: security, Suite: suite + "-security"})
	}
	for i := range in.Snapshots {
		if !strings.HasSuffix(in.Snapshots[i].URL, "/") {
			in.Snapshots[i].URL += "/"
		}
	}
	out, pkgs, err := lockcheck.GenerateInventory(context.Background(), in)
	if err != nil {
		return err
	}
	if err := os.WriteFile(in.Inventory, out, 0o600); err != nil {
		return err
	}
	for _, p := range pkgs {
		fmt.Printf("%s %s: %s (%s)\n", p.Name, p.Version, p.Licence, p.Source)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "licence-inventory: %v\n", err)
		os.Exit(1)
	}
}
