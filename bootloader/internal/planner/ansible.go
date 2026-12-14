// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner

import (
	"encoding/json"
	"fmt"
	"sort"
)

// ansibleReport is the output of the ansible.posix.json callback.
type ansibleReport struct {
	Plays []struct {
		Tasks []struct {
			Task struct {
				Name string `json:"name"`
			} `json:"task"`
			Hosts map[string]ansibleHostResult `json:"hosts"`
		} `json:"tasks"`
	} `json:"plays"`
}

type ansibleHostResult struct {
	Action  string            `json:"action"`
	Changed bool              `json:"changed"`
	Failed  bool              `json:"failed"`
	Skipped bool              `json:"skipped"`
	Msg     string            `json:"msg"`
	Diff    []json.RawMessage `json:"diff"`
}

// ansibleChanges returns one change per host and changed task of a
// check-mode run: "<host>/<task name>".
func ansibleChanges(stage string, data []byte) ([]InfraChange, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var rep ansibleReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("ansible output of %s: %w", stage, err)
	}
	var out []InfraChange
	for _, play := range rep.Plays {
		for _, task := range play.Tasks {
			hosts := make([]string, 0, len(task.Hosts))
			for h := range task.Hosts {
				hosts = append(hosts, h)
			}
			sort.Strings(hosts)
			for _, h := range hosts {
				r := task.Hosts[h]
				if r.Failed {
					return nil, fmt.Errorf("ansible check mode of %s failed on %s at %q", stage, h, task.Task.Name)
				}
				if !r.Changed || r.Skipped {
					continue
				}
				action, reason := ansibleAction(r)
				out = append(out, InfraChange{Stage: stage, Resource: h + "/" + task.Task.Name, Action: action, Reason: reason})
			}
		}
	}
	return out, nil
}

// ansibleAction tells a creation from an update by the task's diff.
func ansibleAction(r ansibleHostResult) (action, reason string) {
	for _, raw := range r.Diff {
		var d struct {
			Before       json.RawMessage `json:"before"`
			BeforeHeader string          `json:"before_header"`
		}
		if json.Unmarshal(raw, &d) != nil {
			continue
		}
		if absent(d.Before) {
			what := d.BeforeHeader
			if what == "" {
				what = r.Action
			}
			return ActionCreate, "new: " + what
		}
	}
	if r.Action == "" {
		return ActionUpdate, "changed in check mode"
	}
	return ActionUpdate, "changed in check mode (" + r.Action + ")"
}

// absent reports whether a diff's "before" side shows that nothing exists.
func absent(before json.RawMessage) bool {
	var s string
	if json.Unmarshal(before, &s) == nil {
		return s == ""
	}
	var m map[string]any
	if json.Unmarshal(before, &m) == nil {
		return m["state"] == "absent"
	}
	return false
}
