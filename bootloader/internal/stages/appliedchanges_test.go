// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// partialTofu plans like fakeTofu and fails its apply after completing the
// given resources, as OpenTofu reports them.
type partialTofu struct {
	fakeTofu
	completed []string
}

func (f *partialTofu) Apply(ctx context.Context, stage, planFile string) error {
	_ = f.fakeTofu.Apply(ctx, stage, planFile)
	return &stages.TofuApplyError{Completed: f.completed, Err: errors.New("tofu apply: exit status 1: Error: context deadline exceeded")}
}

func appliedResources(res stages.Result) []string {
	var out []string
	for _, c := range res.Applied.Infrastructure {
		out = append(out, c.Resource)
	}
	return out
}

// A stage-2 apply that fails reports only the resources OpenTofu completed,
// not every planned one.
func TestStage2ReportsOnlyCompletedChangesWhenApplyFails(t *testing.T) {
	cert, key := testCA(t, "Lab CA")
	ns := "module.cert_manager_namespace.kubernetes_namespace_v1.this[0]"
	tofu := &partialTofu{
		fakeTofu: fakeTofu{plans: [][]byte{tofuPlanJSON(t, ns+"=create", "helm_release.cert_manager=create",
			"helm_release.issuer=create", "helm_release.gateway=create")}},
		completed: []string{ns},
	}
	s2 := newStage2(t, fake.NewClientset(), &tofu.fakeTofu, cert, key)
	s2.Tofu = tofu
	reg, err := stages.NewRegistry(nopStage{1}, s2)
	if err != nil {
		t.Fatal(err)
	}
	p := planWith(
		planner.InfraChange{Stage: "stage2", Resource: ns, Action: "create"},
		planner.InfraChange{Stage: "stage2", Resource: "helm_release.cert_manager", Action: "create"},
		planner.InfraChange{Stage: "stage2", Resource: "helm_release.issuer", Action: "create"},
		planner.InfraChange{Stage: "stage2", Resource: "helm_release.gateway", Action: "create"},
	)
	res, err := reg.Run(context.Background(), p)
	var ae *stages.TofuApplyError
	if !errors.As(err, &ae) {
		t.Fatalf("run: %v, want the apply error", err)
	}
	if got := appliedResources(res); !slices.Equal(got, []string{ns}) {
		t.Errorf("applied %v, want only %s", got, ns)
	}
}

// partialTargetedTofu fails the apply of one stage-3 phase with nothing
// completed.
type partialTargetedTofu struct {
	*targetedTofu
	phase string
}

func (f *partialTargetedTofu) ApplyEnv(ctx context.Context, stage, planFile string, env []string) error {
	if err := f.targetedTofu.ApplyEnv(ctx, stage, planFile, env); err != nil {
		return err
	}
	if filepath.Base(planFile) == "tofu-stage3-"+f.phase+".plan" {
		return &stages.TofuApplyError{Err: errors.New("tofu apply: exit status 1")}
	}
	return nil
}

// A stage-3 phase whose apply fails adds none of its changes; the phases
// before it are reported.
func TestStage3ReportsOnlyCompletedPhasesWhenApplyFails(t *testing.T) {
	plans := map[string][]byte{
		"system":     tofuPlanJSON(t, "kubernetes_service_account_v1.officina_bootloader=create"),
		"namespaces": tofuPlanJSON(t, "module.harbor_namespace.kubernetes_namespace_v1.this[0]=create"),
		"bootstrap":  tofuPlanJSON(t, "helm_release.openbao=create", "helm_release.harbor=create"),
	}
	s, _, tofu, _ := newStage3(t, plans)
	s.Tofu = &partialTargetedTofu{targetedTofu: tofu, phase: "bootstrap"}
	reg, _ := stages.NewRegistry(nopStage{1}, nopStage{2}, s)
	res, err := reg.Run(context.Background(), stage3Plan(
		"kubernetes_service_account_v1.officina_bootloader", "module.harbor_namespace.kubernetes_namespace_v1.this[0]",
		"helm_release.openbao", "helm_release.harbor",
	))
	var ae *stages.TofuApplyError
	if !errors.As(err, &ae) {
		t.Fatalf("run: %v, want the apply error", err)
	}
	want := []string{"kubernetes_service_account_v1.officina_bootloader", "module.harbor_namespace.kubernetes_namespace_v1.this[0]"}
	if got := appliedResources(res); !slices.Equal(got, want) {
		t.Errorf("applied %v, want %v", got, want)
	}
}

// A stage-1 run whose playbook fails reports no change as applied.
func TestStage1ReportsNoChangeWhenApplyFails(t *testing.T) {
	sample, err := os.ReadFile("../../../conformance/testdata/plan/fresh/ansible-stage1.json")
	if err != nil {
		t.Fatal(err)
	}
	ans := &stage1Ansible{check: sample, fail: labConfig().Servers[0].Hostname}
	s1, _, _ := newStage1(t, ans, readyCluster(3, 3))
	changes, err := s1.Changes(context.Background())
	if err != nil || len(changes) == 0 {
		t.Fatalf("changes %v %v", changes, err)
	}
	plan := &planner.Plan{}
	plan.Infrastructure.Changes = changes
	reg, err := stages.NewRegistry(s1)
	if err != nil {
		t.Fatal(err)
	}
	res, err := reg.Run(context.Background(), plan)
	if err == nil {
		t.Fatal("the failed playbook passed")
	}
	if got := appliedResources(res); len(got) != 0 {
		t.Errorf("applied %d change(s) of a failed stage 1: %v", len(got), got)
	}
}

// OpenTofu's apply output names the resources it completed before an error.
func TestTofuApplyErrorNamesTheCompletedResources(t *testing.T) {
	modules := t.TempDir()
	dir := filepath.Join(modules, stages.Modules["stage2"])
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte("# module\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "tofu")
	script := `#!/bin/sh
cat <<'EOF'
module.cert_manager_namespace.kubernetes_namespace_v1.this[0]: Creating...
module.cert_manager_namespace.kubernetes_namespace_v1.this[0]: Creation complete after 0s [id=cert-manager]
module.gateway_namespace.kubernetes_labels.existing[0]: Modifying... [id=apiVersion=v1,kind=Namespace,name=officina-gateway]
module.gateway_namespace.kubernetes_labels.existing[0]: Modifications complete after 1s [id=apiVersion=v1,kind=Namespace,name=officina-gateway]
kubernetes_config_map_v1.old: Destroying... [id=officina-system/old]
kubernetes_config_map_v1.old: Destruction complete after 0s
helm_release.cert_manager: Creating...
helm_release.cert_manager: Still creating... [10s elapsed]
EOF
echo 'Error: context deadline exceeded' >&2
exit 1
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { //nolint:gosec // test script
		t.Fatal(err)
	}
	r := stages.TofuRunner{Binary: bin, ModulesDir: modules, Kubeconfig: "/run/officina/kubeconfig"}
	err := r.Apply(context.Background(), "stage2", filepath.Join(t.TempDir(), "p.plan"))
	var ae *stages.TofuApplyError
	if !errors.As(err, &ae) {
		t.Fatalf("apply: %v, want a TofuApplyError", err)
	}
	want := []string{
		"module.cert_manager_namespace.kubernetes_namespace_v1.this[0]",
		"module.gateway_namespace.kubernetes_labels.existing[0]",
		"kubernetes_config_map_v1.old",
	}
	if !slices.Equal(ae.Completed, want) {
		t.Errorf("completed %v, want %v", ae.Completed, want)
	}
	if ae.Error() == "" || !errors.Is(err, ae.Err) {
		t.Errorf("error %q does not wrap the cause", ae.Error())
	}
}
