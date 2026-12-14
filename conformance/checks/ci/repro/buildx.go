// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package repro

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"
)

// binaryHashStage is the Containerfile stage that writes the hash of the
// binary for a second build that bakes it in (the deployer image).
var binaryHashStage = regexp.MustCompile(`(?im)^FROM\s+\S+\s+AS\s+binary-hash\s*$`)

// BuildxBuilder builds with docker buildx in a new BuildKit builder for every
// build, writes the image as an OCI layout with rewritten timestamps, and
// never pushes.
type BuildxBuilder struct {
	// Network is the BuildKit container's network mode, for example "host"
	// where build containers cannot reach the network otherwise. Empty uses
	// the default.
	Network string
	// Image is the BuildKit image by digest (the lock's buildkit entry).
	// Empty uses the buildx default, which only tests that build fixtures
	// outside the repository do.
	Image string
}

// NewBuildxBuilder returns a builder that uses docker buildx with a new
// BuildKit builder for every build. OFFICINA_REPRO_NETWORK sets its network.
func NewBuildxBuilder() Builder {
	return BuildxBuilder{Network: os.Getenv("OFFICINA_REPRO_NETWORK")}
}

// LockedBuildKit returns the BuildKit image of the component lock under root
// as <source>@<digest>.
func LockedBuildKit(root string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, "charts", "officina-sdv", "components.lock.yaml")) //nolint:gosec // repository file
	if err != nil {
		return "", fmt.Errorf("component lock: %w", err)
	}
	var lf struct {
		Components []struct {
			Name   string `json:"name"`
			Kind   string `json:"kind"`
			Source string `json:"source"`
			Digest string `json:"digest"`
		} `json:"components"`
	}
	if err := yaml.Unmarshal(data, &lf); err != nil {
		return "", fmt.Errorf("component lock: %w", err)
	}
	for _, c := range lf.Components {
		if c.Name == "buildkit" && c.Kind == "image" {
			if c.Source == "" || !digestPattern.MatchString(c.Digest) {
				return "", errors.New("the lock entry buildkit has no source or digest")
			}
			return c.Source + "@" + c.Digest, nil
		}
	}
	return "", errors.New("the component lock has no buildkit image entry")
}

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// BuilderCreateArgs are the arguments of `docker buildx create` for one
// build's builder.
func BuilderCreateArgs(name, network, image string) []string {
	args := []string{"buildx", "create", "--name", name, "--driver", "docker-container"}
	if network != "" {
		args = append(args, "--driver-opt", "network="+network)
	}
	if image != "" {
		args = append(args, "--driver-opt", "image="+image)
	}
	return args
}

// Build builds the image and returns its digest.
func (b BuildxBuilder) Build(ctx context.Context, req BuildRequest) (string, error) {
	tmp, err := os.MkdirTemp("", "officina-repro-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return "", err
	}
	name := "officina-repro-" + hex.EncodeToString(suffix)
	if _, err := docker(ctx, nil, BuilderCreateArgs(name, b.Network, b.Image)...); err != nil {
		return "", err
	}
	defer func() { _, _ = docker(context.WithoutCancel(ctx), nil, "buildx", "rm", "--force", name) }()

	containerfile := filepath.Join(req.ContextDir, filepath.FromSlash(req.Containerfile))
	src, err := os.ReadFile(containerfile) //nolint:gosec // repository file
	if err != nil {
		return "", err
	}
	args := map[string]string{}
	for k, v := range req.BuildArgs {
		args[k] = v
	}
	epoch := strconv.FormatInt(req.SourceDateEpoch, 10)
	env := []string{"SOURCE_DATE_EPOCH=" + epoch}

	if binaryHashStage.Match(src) {
		dest := filepath.Join(tmp, "hash")
		base := buildArgs(name, containerfile, args, epoch)
		base = append(base, "--target", "binary-hash", "--output", "type=local,dest="+dest, req.ContextDir)
		if _, err := docker(ctx, env, base...); err != nil {
			return "", err
		}
		h, err := os.ReadFile(filepath.Join(dest, "binary.sha256")) //nolint:gosec // build output
		if err != nil {
			return "", fmt.Errorf("binary-hash stage wrote no binary.sha256: %w", err)
		}
		args["BINARY_SHA256"] = strings.TrimSpace(string(h))
	}

	meta := filepath.Join(tmp, "metadata.json")
	full := buildArgs(name, containerfile, args, epoch)
	full = append(full,
		"--output", "type=oci,dest="+filepath.Join(tmp, "image.tar")+",rewrite-timestamp=true",
		"--metadata-file", meta, req.ContextDir)
	if _, err := docker(ctx, env, full...); err != nil {
		return "", err
	}
	data, err := os.ReadFile(meta) //nolint:gosec // build output
	if err != nil {
		return "", err
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return "", fmt.Errorf("build metadata: %w", err)
	}
	d, _ := m["containerimage.digest"].(string)
	if d == "" {
		return "", errors.New("build metadata has no image digest")
	}
	return d, nil
}

func buildArgs(builder, containerfile string, args map[string]string, epoch string) []string {
	out := []string{"buildx", "build", "--builder", builder, "--file", containerfile,
		"--provenance=false", "--sbom=false", "--no-cache",
		"--build-arg", "SOURCE_DATE_EPOCH=" + epoch}
	for k, v := range args {
		out = append(out, "--build-arg", k+"="+v)
	}
	return out
}

func docker(ctx context.Context, env []string, args ...string) ([]byte, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, fmt.Errorf("docker not found on PATH: %w", err)
	}
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 2000 {
			msg = "..." + msg[len(msg)-2000:]
		}
		return nil, fmt.Errorf("docker %s %s: %w: %s", args[0], args[1], err, msg)
	}
	return stdout.Bytes(), nil
}
