// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package noderemove

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// fakeLab removes its fourth node properly unless a field breaks it.
type fakeLab struct {
	nodes        int
	removeFirst  bool // the plan removes before it drains
	stays        bool // the node is still there after apply
	acceptsTwo   bool // two servers are accepted
	shrinksOnTwo bool // the refused run removes a node all the same
}

func (f *fakeLab) Spare() (string, error) { return "node4", nil }

func (f *fakeLab) Plan(_ context.Context, keep int) (labkit.DeployerResult, error) {
	if keep < MinServers && !f.acceptsTwo {
		return labkit.DeployerResult{ExitCode: 2}, nil
	}
	changes := []map[string]string{
		{"resource": "node/node4/drain", "action": "update"},
		{"resource": "node/node4", "action": "delete"},
	}
	if f.removeFirst {
		changes[0], changes[1] = changes[1], changes[0]
	}
	b, _ := json.Marshal(map[string]any{"infrastructure": map[string]any{"changes": changes}})
	return labkit.DeployerResult{Stdout: b}, nil
}

func (f *fakeLab) Apply(_ context.Context, keep int) (labkit.DeployerResult, error) {
	if keep < MinServers {
		if f.shrinksOnTwo {
			f.nodes--
		}
		if !f.acceptsTwo {
			return labkit.DeployerResult{ExitCode: 2}, nil
		}
		return labkit.DeployerResult{}, nil
	}
	if !f.stays {
		f.nodes = 3
	}
	return labkit.DeployerResult{}, nil
}

func (f *fakeLab) NodeExists(context.Context, string) (bool, error) { return f.nodes > 3, nil }
func (f *fakeLab) Nodes(context.Context) (int, error)               { return f.nodes, nil }

func TestNodeRemovePasses(t *testing.T) {
	r, err := Evaluate(context.Background(), &fakeLab{nodes: 4})
	if err != nil || r.Verdict != checks.Pass {
		t.Fatalf("verdict %s %v, err %v", r.Verdict, r.Observations, err)
	}
}

func TestNodeRemoveFailures(t *testing.T) {
	cases := map[string]struct {
		lab  *fakeLab
		want string
	}{
		"removed before drained": {&fakeLab{nodes: 4, removeFirst: true}, "drain of node4 before"},
		"node stays":             {&fakeLab{nodes: 4, stays: true}, "still a node"},
		"two servers accepted":   {&fakeLab{nodes: 4, acceptsTwo: true}, "not refused"},
		"refused run shrinks":    {&fakeLab{nodes: 4, shrinksOnTwo: true}, "changed the number of nodes"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r, err := Evaluate(context.Background(), tc.lab)
			if err != nil {
				t.Fatal(err)
			}
			if r.Verdict != checks.Fail || !strings.Contains(strings.Join(r.Observations, "\n"), tc.want) {
				t.Errorf("verdict %s, problems %v; want %q", r.Verdict, r.Observations, tc.want)
			}
		})
	}
}

func TestChanges(t *testing.T) {
	if _, err := Changes([]byte("[")); err == nil {
		t.Error("invalid output accepted")
	}
}
