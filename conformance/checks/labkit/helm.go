// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

// Release is a Helm release with the locked chart it was installed from.
type Release struct {
	Name, Namespace string
	Chart, Repo     string
	Version         string
}

// LockedRelease returns a release of a locked chart.
func LockedRelease(l *Lock, chart, release, namespace string) (Release, error) {
	for _, c := range l.Components {
		if c.Name == chart && c.Kind == "chart" {
			name := c.Chart.Name
			if name == "" {
				name = c.Name
			}
			return Release{Name: release, Namespace: namespace, Chart: name, Repo: c.Source, Version: c.Version}, nil
		}
	}
	return Release{}, fmt.Errorf("no locked chart %s", chart)
}

// Helm runs the Helm client of the component lock against the lab with the
// run's kubeconfig, for the conformance scenarios that change a release by
// hand. Callers check RequireTestLab first.
type Helm struct {
	Binary     string
	Kubeconfig string
	// Exec runs the binary; exec.CommandContext when nil.
	Exec func(ctx context.Context, name string, args ...string) *exec.Cmd
}

func (h *Helm) run(ctx context.Context, args ...string) ([]byte, error) {
	mk := h.Exec
	if mk == nil {
		mk = exec.CommandContext
	}
	bin := h.Binary
	if bin == "" {
		bin = "helm"
	}
	cmd := mk(ctx, bin, args...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("helm %s: %w: %s", args[0], err, strings.TrimSpace(errOut.String()))
	}
	return out.Bytes(), nil
}

// SetValue changes one value of a release, keeping its other values, with
// the locked chart and version.
func (h *Helm) SetValue(ctx context.Context, r Release, key, value string) error {
	_, err := h.run(ctx, "upgrade", r.Name, r.Chart, "--repo", r.Repo, "--version", r.Version,
		"--namespace", r.Namespace, "--kubeconfig", h.Kubeconfig, "--reuse-values", "--set", key+"="+value, "--wait")
	return err
}

// Value returns one value of a release (a dotted key), as text.
func (h *Helm) Value(ctx context.Context, r Release, key string) (string, bool, error) {
	out, err := h.run(ctx, "get", "values", r.Name, "--namespace", r.Namespace, "--kubeconfig", h.Kubeconfig, "-o", "json")
	if err != nil {
		return "", false, err
	}
	var v any
	if err := json.Unmarshal(out, &v); err != nil {
		return "", false, fmt.Errorf("helm get values %s: %w", r.Name, err)
	}
	for _, part := range strings.Split(key, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return "", false, nil
		}
		if v, ok = m[part]; !ok {
			return "", false, nil
		}
	}
	return fmt.Sprint(v), true, nil
}
