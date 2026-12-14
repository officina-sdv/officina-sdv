// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// fakeWorkflows is the Argo Workflows API: it records submissions and
// answers each with a scripted outcome.
type fakeWorkflows struct {
	submitted []map[string]string
	templates []string
	rotated   []string
	phase     string
	waited    int
}

func (f *fakeWorkflows) Submit(_ context.Context, namespace, template string, params map[string]string) (string, error) {
	if namespace != "officina-handshake" {
		return "", errors.New("wrong namespace " + namespace)
	}
	f.templates = append(f.templates, template)
	f.submitted = append(f.submitted, params)
	return "officina-secret-rotation-abc12", nil
}

func (f *fakeWorkflows) Wait(_ context.Context, namespace, name string) (stages.WorkflowOutcome, error) {
	f.waited++
	return stages.WorkflowOutcome{Name: name, Phase: f.phase, Rotated: f.rotated}, nil
}

func planWithSecrets(names ...string) *planner.Plan {
	p := &planner.Plan{}
	for _, n := range names {
		p.Infrastructure.Changes = append(p.Infrastructure.Changes,
			planner.InfraChange{Stage: "stage4", Resource: "secret/" + n, Action: "update", Reason: "max age exceeded"})
	}
	return p
}

func TestRotationOnlyWhenThePlanListsOverdueSecrets(t *testing.T) {
	wf := &fakeWorkflows{phase: "Succeeded"}
	r := stages.SecretRotation{Workflows: wf, MaxAgeDays: 45}
	applied, err := r.Run(context.Background(), &planner.Plan{})
	if err != nil || len(applied) != 0 || len(wf.submitted) != 0 {
		t.Fatalf("no overdue secret: applied %v, submitted %v, err %v", applied, wf.submitted, err)
	}
}

func TestRotationSubmitsOverdueScope(t *testing.T) {
	wf := &fakeWorkflows{phase: "Succeeded", rotated: []string{"sso-harbor", "rgw-admin"}}
	r := stages.SecretRotation{Workflows: wf, MaxAgeDays: 45}
	applied, err := r.Run(context.Background(), planWithSecrets("rgw-admin", "sso-harbor"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(wf.templates, []string{"officina-secret-rotation"}) || wf.waited != 1 {
		t.Fatalf("templates %v, waited %d", wf.templates, wf.waited)
	}
	if p := wf.submitted[0]; p["scope"] != "overdue" || p["max-age-days"] != "45" || len(p) != 2 {
		t.Errorf("parameters %v, want scope overdue and max-age-days 45", p)
	}
	var got []string
	for _, c := range applied {
		if c.Stage != "stage4" || c.Action != "update" {
			t.Errorf("applied change %+v", c)
		}
		got = append(got, c.Resource)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"secret/rgw-admin", "secret/sso-harbor"}) {
		t.Errorf("applied %v", got)
	}
}

func TestUnplannedRotationStopsTheRun(t *testing.T) {
	wf := &fakeWorkflows{phase: "Succeeded", rotated: []string{"sso-harbor", "keycloak-db"}}
	r := stages.SecretRotation{Workflows: wf, MaxAgeDays: 30}
	_, err := r.Run(context.Background(), planWithSecrets("sso-harbor"))
	var ex interface{ ExitCode() int }
	if !errors.As(err, &ex) || ex.ExitCode() != 1 || !strings.Contains(err.Error(), "keycloak-db") {
		t.Fatalf("error %v, want exit 1 naming keycloak-db", err)
	}
}

func TestFailedRotationWorkflowExits1(t *testing.T) {
	wf := &fakeWorkflows{phase: "Failed"}
	r := stages.SecretRotation{Workflows: wf, MaxAgeDays: 30}
	_, err := r.Run(context.Background(), planWithSecrets("sso-harbor"))
	var ex interface{ ExitCode() int }
	if !errors.As(err, &ex) || ex.ExitCode() != 1 || !strings.Contains(err.Error(), "officina-secret-rotation-abc12") {
		t.Fatalf("error %v, want exit 1 naming the workflow", err)
	}
}
