// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner

import (
	"encoding/json"
	"fmt"
	"slices"
)

// tofuPlan is the part of `tofu show -json` that the planner reads.
type tofuPlan struct {
	ResourceDrift   []tofuResource `json:"resource_drift"`
	ResourceChanges []tofuResource `json:"resource_changes"`
}

type tofuResource struct {
	Address string `json:"address"`
	Mode    string `json:"mode"`
	Type    string `json:"type"`
	Change  struct {
		Actions []string `json:"actions"`
	} `json:"change"`
}

// tofuChanges returns the managed-resource changes of a stage's plan and the
// resources that drifted since the last apply. A resource is drift only when
// the refresh found it changed and the plan reverts it: OpenTofu plans back
// every configured attribute that differs, so a refreshed difference without
// a planned change is in attributes the configuration does not set (such as
// the resource version and status of a workload).
func tofuChanges(stage string, data []byte) ([]InfraChange, []Drift, error) {
	if len(data) == 0 {
		return nil, nil, nil
	}
	var p tofuPlan
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, nil, fmt.Errorf("opentofu plan of %s: %w", stage, err)
	}
	changed := map[string]bool{}
	for _, r := range p.ResourceChanges {
		if r.Mode != "data" && tofuAction(r.Change.Actions) != "" {
			changed[r.Address] = true
		}
	}
	drifted := map[string]bool{}
	var drift []Drift
	for _, r := range p.ResourceDrift {
		if r.Mode == "data" || tofuAction(r.Change.Actions) == "" || !changed[r.Address] {
			continue
		}
		drifted[r.Address] = true
		drift = append(drift, Drift{Layer: LayerInfrastructure, Stage: stage, Resource: r.Address})
	}
	var changes []InfraChange
	for _, r := range p.ResourceChanges {
		if r.Mode == "data" {
			continue
		}
		action := tofuAction(r.Change.Actions)
		if action == "" {
			continue
		}
		reason := "configuration differs from the state (" + r.Type + ")"
		switch {
		case drifted[r.Address]:
			reason = "drift: changed outside the deployer, reverted to the configuration"
		case action == ActionCreate:
			reason = "new resource (" + r.Type + ")"
		case action == ActionDelete:
			reason = "no longer in the configuration (" + r.Type + ")"
		case action == ActionReplace:
			reason = "change needs replacement (" + r.Type + ")"
		}
		changes = append(changes, InfraChange{Stage: stage, Resource: r.Address, Action: action, Reason: reason})
	}
	return changes, drift, nil
}

// tofuAction maps OpenTofu's action list to a plan action, or "" for none.
func tofuAction(actions []string) string {
	switch {
	case slices.Equal(actions, []string{"create"}):
		return ActionCreate
	case slices.Equal(actions, []string{"update"}):
		return ActionUpdate
	case slices.Equal(actions, []string{"delete"}):
		return ActionDelete
	case slices.Contains(actions, "create") && slices.Contains(actions, "delete"):
		return ActionReplace
	default:
		return ""
	}
}
