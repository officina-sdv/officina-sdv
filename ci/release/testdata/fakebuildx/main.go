// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Command fakebuildx stands in for `docker buildx` in the release tests. For
// `build ... --output type=image,name=<ref>,push=true ... --metadata-file <f>`
// it pushes a small random image whose config carries the --label values to
// <ref> (plain HTTP when FAKEBUILDX_INSECURE=1), writes the pushed digest to
// the metadata file as BuildKit does, and appends its arguments to
// $FAKEBUILDX_LOG.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "fakebuildx:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if log := os.Getenv("FAKEBUILDX_LOG"); log != "" {
		f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // test log
		if err != nil {
			return err
		}
		fmt.Fprintln(f, strings.Join(args, " "))
		_ = f.Close()
	}
	if len(args) == 0 || args[0] != "build" {
		return fmt.Errorf("unsupported command %v", args)
	}
	labels := map[string]string{}
	buildArgs := map[string]string{}
	var ref, metadata, file, target, localDest string
	var push bool
	for i := 1; i < len(args); i++ {
		next := func() string {
			i++
			if i >= len(args) {
				return ""
			}
			return args[i]
		}
		switch args[i] {
		case "--label":
			k, v, _ := strings.Cut(next(), "=")
			labels[k] = v
		case "--output":
			out := next()
			local := strings.Contains(out, "type=local")
			for _, part := range strings.Split(out, ",") {
				k, v, _ := strings.Cut(part, "=")
				switch k {
				case "name":
					ref = v
				case "push":
					push = v == "true"
				case "dest":
					if local {
						localDest = v
					}
				}
			}
		case "--metadata-file":
			metadata = next()
		case "--file", "-f":
			file = next()
		case "--target":
			target = next()
		case "--build-arg":
			k, v, _ := strings.Cut(next(), "=")
			buildArgs[k] = v
		case "--platform", "--builder", "--provenance", "--sbom":
			next()
		}
	}
	src, err := os.ReadFile(file) //nolint:gosec // test fixture
	if err != nil {
		return fmt.Errorf("containerfile: %w", err)
	}
	// Like bootloader/Containerfile: the binary-hash stage writes the hash of
	// the binary built with the all-zero placeholder, and the image build
	// refuses any other BINARY_SHA256.
	hashStage := strings.Contains(string(src), " AS binary-hash")
	if target == "binary-hash" {
		if !hashStage || localDest == "" {
			return fmt.Errorf("--target binary-hash needs the stage and --output type=local,dest=<dir>")
		}
		if err := os.MkdirAll(localDest, 0o750); err != nil {
			return err
		}
		return os.WriteFile(localDest+"/binary.sha256", []byte(os.Getenv("FAKEBUILDX_BINARY_SHA256")+"\n"), 0o600)
	}
	if hashStage && buildArgs["BINARY_SHA256"] != "" && buildArgs["BINARY_SHA256"] != os.Getenv("FAKEBUILDX_BINARY_SHA256") {
		return fmt.Errorf("BINARY_SHA256 %s does not match this build (%s)", buildArgs["BINARY_SHA256"], os.Getenv("FAKEBUILDX_BINARY_SHA256"))
	}
	if ref == "" || !push || metadata == "" {
		return fmt.Errorf("need --output type=image,name=<ref>,push=true and --metadata-file")
	}
	img, err := random.Image(256, 1)
	if err != nil {
		return err
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return err
	}
	cfg = cfg.DeepCopy()
	cfg.Config.Labels = labels
	img, err = mutate.ConfigFile(img, cfg)
	if err != nil {
		return err
	}
	var opts []name.Option
	if os.Getenv("FAKEBUILDX_INSECURE") == "1" {
		opts = append(opts, name.Insecure)
	}
	r, err := name.ParseReference(ref, opts...)
	if err != nil {
		return err
	}
	if err := remote.Write(r, img); err != nil {
		return err
	}
	d, err := img.Digest()
	if err != nil {
		return err
	}
	out, _ := json.Marshal(map[string]string{"containerimage.digest": d.String()})
	return os.WriteFile(metadata, out, 0o600)
}
