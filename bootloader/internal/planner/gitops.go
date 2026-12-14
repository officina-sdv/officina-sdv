// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	yamlv3 "go.yaml.in/yaml/v3"
	"sigs.k8s.io/yaml"
)

// ReasonToBeCreated is the reason of every GitOps change on a fresh lab.
const ReasonToBeCreated = "to be created"

// rootApplicationChanges lists the Applications rendered from the root chart
// as changes "to be created".
func rootApplicationChanges(data []byte) ([]GitOpsChange, error) {
	var out []GitOpsChange
	dec := yamlv3.NewDecoder(bytes.NewReader(data))
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("root applications: %w", err)
		}
		if doc == nil || doc["kind"] != "Application" {
			continue
		}
		meta, _ := doc["metadata"].(map[string]any)
		name, _ := meta["name"].(string)
		if name == "" {
			return nil, errors.New("root applications: an Application without a name")
		}
		out = append(out, GitOpsChange{Application: RootApplication, Resource: "Application/" + name, Action: ActionCreate, Reason: ReasonToBeCreated})
	}
	return out, nil
}

type applicationList struct {
	Items []application `json:"items"`
}

type application struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Spec struct {
		Source struct {
			TargetRevision string `json:"targetRevision"`
		} `json:"source"`
	} `json:"spec"`
	Status struct {
		Sync struct {
			Status   string `json:"status"`
			Revision string `json:"revision"`
		} `json:"sync"`
		Resources []struct {
			Group           string `json:"group"`
			Kind            string `json:"kind"`
			Namespace       string `json:"namespace"`
			Name            string `json:"name"`
			Status          string `json:"status"`
			RequiresPruning bool   `json:"requiresPruning"`
		} `json:"resources"`
	} `json:"status"`
}

// applicationChanges lists every out-of-sync resource of the live
// Applications. A change is explained by a configuration change that reaches
// the resource, by a new revision, or else it is drift.
func applicationChanges(data []byte, revision string, values map[string][]string) ([]GitOpsChange, []Drift, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil, nil
	}
	var list applicationList
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, nil, fmt.Errorf("gitops applications: %w", err)
	}
	var changes []GitOpsChange
	var drift []Drift
	for _, app := range list.Items {
		newRevision := revision != "" && app.Status.Sync.Revision != "" && app.Status.Sync.Revision != revision
		for _, r := range app.Status.Resources {
			if r.Status != "OutOfSync" {
				continue
			}
			res := resourceName(r.Kind, r.Namespace, r.Name)
			action := ActionUpdate
			if r.RequiresPruning {
				action = ActionDelete
			}
			c := GitOpsChange{Application: app.Metadata.Name, Resource: res, Action: action}
			switch {
			case r.Kind == "Application" && len(values[r.Name]) > 0:
				fields := append([]string(nil), values[r.Name]...)
				sort.Strings(fields)
				c.Reason = "config: " + strings.Join(fields, ", ")
			case newRevision:
				c.Reason = "revision: " + revision
			default:
				c.Reason = "drift: changed outside GitOps, reverted to the revision"
				drift = append(drift, Drift{Layer: LayerGitOps, Application: app.Metadata.Name, Resource: res})
			}
			changes = append(changes, c)
		}
	}
	return changes, drift, nil
}

// resourceName is Kind/name for Applications and cluster-scoped objects, and
// Kind/namespace/name otherwise.
func resourceName(kind, namespace, name string) string {
	if kind == "Application" || namespace == "" {
		return kind + "/" + name
	}
	return kind + "/" + namespace + "/" + name
}

func parseValueChanges(data []byte) (map[string][]string, error) {
	var m map[string][]string
	if err := yaml.UnmarshalStrict(data, &m); err != nil {
		return nil, fmt.Errorf("value changes: %w", err)
	}
	return m, nil
}
