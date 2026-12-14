// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
)

type collectFakes struct {
	calls  []string
	failOn string
}

func (f *collectFakes) step(name string, out []byte) ([]byte, error) {
	f.calls = append(f.calls, name)
	if name == f.failOn {
		return nil, errors.New(name + " failed")
	}
	return out, nil
}

func (f *collectFakes) Check(_ context.Context, stage string) ([]byte, error) {
	return f.step("ansible:"+stage, []byte(`{"plays": [], "stats": {}}`))
}

func (f *collectFakes) Plan(_ context.Context, stage, planFile string) ([]byte, error) {
	return f.step("tofu:"+stage+":"+filepath.Base(planFile), []byte(`{"resource_changes": []}`))
}

func (f *collectFakes) Diff(context.Context) ([]byte, error) { return f.step("addons", []byte("")) }

type gitopsFake struct{ f *collectFakes }

func (g gitopsFake) Diff(_ context.Context, rev string) ([]byte, error) {
	return g.f.step("gitops:"+rev, nil)
}

func (g gitopsFake) RootApplications(_ context.Context, rev string) ([]byte, error) {
	return g.f.step("root:"+rev, []byte("apps"))
}

func runners(f *collectFakes, cluster bool) planner.Runners {
	return planner.Runners{Ansible: f, Tofu: f, Addons: f, GitOps: gitopsFake{f}, PlanDir: "/var/lib/officina-bootloader/run", ClusterExists: cluster, Revision: revision}
}

func TestCollectRunsEveryRunnerInPlanOrder(t *testing.T) {
	f := &collectFakes{}
	src, err := planner.Collect(context.Background(), runners(f, true))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ansible:stage1", "addons", "tofu:stage2:tofu-stage2.plan", "tofu:stage3:tofu-stage3.plan", "gitops:" + revision}
	if !slices.Equal(f.calls, want) {
		t.Errorf("calls %v", f.calls)
	}
	// A live diff that returns nothing is an empty list, not "no cluster".
	if src.Applications == nil || src.RootApplications != nil {
		t.Errorf("installed lab sources: %+v", src)
	}

	f = &collectFakes{}
	src, err = planner.Collect(context.Background(), runners(f, false))
	if err != nil || string(src.RootApplications) != "apps" || src.Applications != nil {
		t.Errorf("fresh lab: %+v %v", src, err)
	}
	if f.calls[len(f.calls)-1] != "root:"+revision {
		t.Errorf("fresh lab calls %v", f.calls)
	}
}

func TestCollectStopsAtTheFirstFailure(t *testing.T) {
	for _, step := range []string{"ansible:stage1", "addons", "tofu:stage3:tofu-stage3.plan", "gitops:" + revision, "root:" + revision} {
		f := &collectFakes{failOn: step}
		_, err := planner.Collect(context.Background(), runners(f, !strings.HasPrefix(step, "root:")))
		if err == nil || !strings.Contains(err.Error(), step+" failed") {
			t.Errorf("%s: %v", step, err)
		}
		if f.calls[len(f.calls)-1] != step {
			t.Errorf("%s: ran on after the failure: %v", step, f.calls)
		}
	}
}

func TestBuildMapsEveryOpenTofuAction(t *testing.T) {
	tofu := []byte(`{"resource_changes": [
	  {"address": "a.create", "change": {"actions": ["create"]}},
	  {"address": "a.update", "change": {"actions": ["update"]}},
	  {"address": "a.delete", "change": {"actions": ["delete"]}},
	  {"address": "a.replace", "change": {"actions": ["delete", "create"]}},
	  {"address": "a.read", "change": {"actions": ["read"]}},
	  {"address": "a.noop", "change": {"actions": ["no-op"]}}
	]}`)
	ansible := []byte(`{"plays": [{"play": {"name": "p"}, "tasks": [
	  {"task": {"name": "t-update"}, "hosts": {"node1": {"changed": true, "action": "ansible.builtin.template", "diff": [{"before": "old", "after": "new"}]}}},
	  {"task": {"name": "t-bare"}, "hosts": {"node1": {"changed": true}}},
	  {"task": {"name": "t-absent"}, "hosts": {"node1": {"changed": true, "action": "file", "diff": [{"before": {"state": "absent"}}]}}},
	  {"task": {"name": "t-baddiff"}, "hosts": {"node1": {"changed": true, "action": "copy", "diff": ["not an object"]}}}
	]}], "stats": {}}`)
	p, err := planner.Build(header(), planner.Environment{}, &planner.Sources{
		Ansible: map[string][]byte{"stage1": ansible},
		Tofu:    map[string][]byte{"stage2": tofu},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range p.Infrastructure.Changes {
		got[c.Resource] = c.Action
	}
	want := map[string]string{
		"a.create": "create", "a.update": "update", "a.delete": "delete", "a.replace": "replace",
		"node1/t-update": "update", "node1/t-bare": "update", "node1/t-absent": "create", "node1/t-baddiff": "update",
	}
	for r, a := range want {
		if got[r] != a {
			t.Errorf("%s: action %q, want %q (all %v)", r, got[r], a, got)
		}
	}
	if _, ok := got["a.read"]; ok {
		t.Error("a read is not a change")
	}
}
