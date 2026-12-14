// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"

	"github.com/spf13/cobra"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// postRenderCommand is the Helm post-renderer that OpenTofu runs inside the
// deployer while it installs a chart. It is internal: hidden, without flags
// of its own, reading manifests on stdin and writing them on stdout. Its
// arguments are the steps, applied in order: a named post-renderer, or
// inventory:<stage>:<component> for the inventory labels.
func postRenderCommand() *cobra.Command {
	return &cobra.Command{
		Use:    "postrender <step>...",
		Hidden: true,
		Args: func(c *cobra.Command, args []string) error {
			if err := cobra.MinimumNArgs(1)(c, args); err != nil {
				return &exitError{code: exitConfig, name: "invalid-flags", msg: err.Error()}
			}
			return nil
		},
		RunE: func(c *cobra.Command, args []string) error {
			fn, err := stages.PostRenderChain(args)
			if err != nil {
				return &exitError{code: exitConfig, name: "invalid-flags", msg: err.Error()}
			}
			in, err := io.ReadAll(c.InOrStdin())
			if err != nil {
				return err
			}
			out, err := fn(in)
			if err != nil {
				return &exitError{code: exitInternal, name: "post-render", msg: err.Error()}
			}
			_, err = c.OutOrStdout().Write(out)
			return err
		},
	}
}
