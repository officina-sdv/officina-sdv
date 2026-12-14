// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// HelmRenderer lints and renders charts with the helm binary on PATH, which is
// installed from the component lock.
type HelmRenderer struct {
	// Binary defaults to "helm".
	Binary string
}

func (h HelmRenderer) bin() string {
	if h.Binary != "" {
		return h.Binary
	}
	return "helm"
}

// Lint runs helm lint on the chart.
func (h HelmRenderer) Lint(ctx context.Context, chartDir string) error {
	_, err := run(ctx, nil, h.bin(), "lint", "--strict", chartDir)
	return err
}

// Render runs helm template on the chart with the lab values and the pinned
// Kubernetes version. A missing values file renders the chart's defaults.
func (h HelmRenderer) Render(ctx context.Context, chartDir, valuesFile string) ([]byte, error) {
	args := []string{"template", filepath.Base(chartDir), chartDir, "--kube-version", KubernetesVersion}
	if valuesFile != "" {
		if _, err := os.Stat(valuesFile); err == nil {
			args = append(args, "--values", valuesFile)
		}
	}
	return run(ctx, nil, h.bin(), args...)
}

// RenderWith runs helm template with several values files, later files
// overriding earlier ones.
func (h HelmRenderer) RenderWith(ctx context.Context, chartDir string, valuesFiles []string) ([]byte, error) {
	args := []string{"template", filepath.Base(chartDir), chartDir, "--kube-version", KubernetesVersion}
	for _, f := range valuesFiles {
		args = append(args, "--values", f)
	}
	return run(ctx, nil, h.bin(), args...)
}

// KubeconformValidator validates manifests with the kubeconform binary on
// PATH, installed from the component lock, against the schemas of the pinned
// Kubernetes version. Custom resources whose schema is not published are
// skipped by kubeconform and reported in its summary.
type KubeconformValidator struct {
	// Binary defaults to "kubeconform".
	Binary string
}

// Validate validates a manifest stream.
func (k KubeconformValidator) Validate(ctx context.Context, manifests []byte) error {
	bin := k.Binary
	if bin == "" {
		bin = "kubeconform"
	}
	_, err := run(ctx, manifests, bin, "-strict", "-summary", "-ignore-missing-schemas",
		"-kubernetes-version", KubernetesVersion, "-")
	return err
}

func run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	if _, err := exec.LookPath(name); err != nil {
		return nil, fmt.Errorf("%s not found on PATH (install it from the component lock): %w", name, err)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) && msg != "" {
			return nil, fmt.Errorf("%s: %s", name, msg)
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return stdout.Bytes(), nil
}
