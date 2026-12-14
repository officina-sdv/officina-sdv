// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

// The secret rotation workflow of the platform.
const (
	RotationNamespace = "officina-handshake"
	RotationTemplate  = "officina-secret-rotation"
	secretResource    = "secret/"
)

// WorkflowOutcome is the end of one rotation workflow.
type WorkflowOutcome struct {
	Name  string
	Phase string
	// Rotated lists the managed secrets the workflow rotated, by name.
	Rotated []string
}

// Workflows submits a WorkflowTemplate and waits for its workflow.
type Workflows interface {
	Submit(ctx context.Context, namespace, template string, params map[string]string) (string, error)
	Wait(ctx context.Context, namespace, name string) (WorkflowOutcome, error)
}

// SecretRotation is the step of stage 4 that renews the managed secrets the
// run's plan lists as older than their maximum age.
type SecretRotation struct {
	Workflows  Workflows
	MaxAgeDays int
}

type rotationError struct{ msg string }

func (e *rotationError) Error() string { return e.msg }

// ExitCode implements the exit status.
func (e *rotationError) ExitCode() int { return exitInternal }

// Run submits the rotation with scope overdue only when the plan lists
// overdue secrets, waits for it and returns the rotated secrets as applied
// changes. A rotation the plan did not list, or a failed workflow, stops the
// run with exit 1.
func (r SecretRotation) Run(ctx context.Context, p *planner.Plan) ([]planner.InfraChange, error) {
	planned := map[string]planner.InfraChange{}
	if p != nil {
		for _, c := range p.Infrastructure.Changes {
			if c.Stage == "stage4" && strings.HasPrefix(c.Resource, secretResource) {
				planned[strings.TrimPrefix(c.Resource, secretResource)] = c
			}
		}
	}
	if len(planned) == 0 {
		return nil, nil
	}
	params := map[string]string{"scope": "overdue", "max-age-days": strconv.Itoa(r.MaxAgeDays)}
	name, err := r.Workflows.Submit(ctx, RotationNamespace, RotationTemplate, params)
	if err != nil {
		return nil, fmt.Errorf("submit %s: %w", RotationTemplate, err)
	}
	out, err := r.Workflows.Wait(ctx, RotationNamespace, name)
	if err != nil {
		return nil, fmt.Errorf("wait for %s: %w", name, err)
	}
	if out.Phase != "Succeeded" {
		return nil, &rotationError{fmt.Sprintf("secret rotation workflow %s ended %s", name, out.Phase)}
	}
	rotated := slices.Clone(out.Rotated)
	sort.Strings(rotated)
	applied := make([]planner.InfraChange, 0, len(rotated))
	for _, n := range rotated {
		c, ok := planned[n]
		if !ok {
			return applied, &rotationError{fmt.Sprintf("secret rotation workflow %s rotated %s, which the plan did not list", name, n)}
		}
		applied = append(applied, c)
	}
	return applied, nil
}
