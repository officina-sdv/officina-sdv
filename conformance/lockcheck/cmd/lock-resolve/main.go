// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Command lock-resolve maintains the component lock
// (charts/officina-sdv/components.lock.yaml). Maintainer tooling: it fetches
// from upstream registries and download servers and refuses to run in CI.
//
//	lock-resolve resolve [--repo <dir>] [--lock <file>] [--scanner <name>]
//	lock-resolve pin --image <name> --digest <d> --built-from <sha> --base-image <name>
//	    (--sbom <file> | --sbom-attestation <file>)
//	    [--distribution-snapshot <url> [--security-snapshot <url>] --package-list <file>]
//	    [--version <v> --source <ref> --licence <spdx> --stage <stage>]
//	lock-resolve get <name> <field>
//
// resolve resolves every image (index digest), chart (OCI manifest digest or
// archive SHA-256) and binary (file SHA-256), fails when a recorded digest
// differs, and writes the SPDX JSON SBOM of every image from its digest with
// the scanner named in the lock. pin records a project image released from an
// earlier commit together with the SBOM attached to its release.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, os.Getenv)
	stop()
	os.Exit(code)
}

func usage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: lock-resolve resolve|pin|get [flags]")
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	var err error
	switch args[0] {
	case "resolve":
		err = cmdResolve(ctx, args[1:], stdout, stderr, getenv)
	case "pin":
		err = cmdPin(args[1:], stdout, stderr, getenv)
	case "get":
		err = cmdGet(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	default:
		usage(stderr)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "lock-resolve %s: %v\n", args[0], err)
		var ue usageError
		if asUsage(err, &ue) {
			return 2
		}
		return 1
	}
	return 0
}
