// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Command addon-render renders the stage-1 cluster add-ons exactly as the
// deployer does, from the add-on definitions and the locked archives placed
// by `lock-tool --addon-archives`, for the admission policy tests. It is a
// development tool and not part of the deployer image.
package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "addon-render:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fl := flag.NewFlagSet("addon-render", flag.ContinueOnError)
	defs := fl.String("addons", "bootloader/addons", "add-on definitions")
	archives := fl.String("archives", ".tools/addons", "locked add-on archives (lock-tool --addon-archives)")
	lockPath := fl.String("lock", "charts/officina-sdv/components.lock.yaml", "component lock")
	out := fl.String("out", ".tools/addons/rendered.yaml", "rendered manifests")
	if err := fl.Parse(args); err != nil {
		return err
	}
	l, err := lock.Load(*lockPath)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "addon-render-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	// The definitions with the archives laid over them, as in the image.
	if err := os.CopyFS(work, os.DirFS(*defs)); err != nil {
		return err
	}
	err = filepath.WalkDir(*archives, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(p) == ".yaml" && filepath.Base(p) == "rendered.yaml" {
			return err
		}
		rel, _ := filepath.Rel(*archives, p)
		data, err := os.ReadFile(p) //nolint:gosec // placed by lock-tool
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(work, filepath.Dir(rel)), 0o750); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(work, rel), data, 0o600)
	})
	if err != nil {
		return err
	}
	rendered, err := stages.RenderAddons(stages.AddonOptions{
		AddonsDir: work, Lock: l,
		LabValues: map[string]any{"k8sServiceHost": "192.0.2.10", "k8sServicePort": "6443"},
		// The example zone of the chart checks' lab values.
		Zone: "lab1.example.org",
	})
	if err != nil {
		return err
	}
	var all []byte
	for _, r := range rendered {
		all = append(all, []byte("---\n# add-on "+r.Name+"\n")...)
		all = append(all, r.Manifest...)
		all = append(all, '\n')
	}
	return os.WriteFile(*out, all, 0o600)
}
