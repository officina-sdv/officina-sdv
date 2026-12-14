// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// tfBlock returns the text of one resource block of a module file, up to the
// next top-level block.
func tfBlock(t *testing.T, tf, typ, name string) string {
	t.Helper()
	start := strings.Index(tf, `resource "`+typ+`" "`+name+`" {`)
	if start < 0 {
		t.Fatalf("no resource %s.%s", typ, name)
	}
	rest := tf[start+1:]
	if end := regexp.MustCompile(`\n(resource|module|locals|data) `).FindStringIndex(rest); end != nil {
		rest = rest[:end[0]]
	}
	return rest
}

func tfList(t *testing.T, block, attr string) []string {
	t.Helper()
	m := regexp.MustCompile(`(?s)\b`+attr+`\s*=\s*\[([^\]]*)\]`).FindAllStringSubmatch(block, -1)
	if len(m) != 1 {
		t.Fatalf("%d %s lists, want one in\n%s", len(m), attr, block)
	}
	var out []string
	for _, v := range strings.Split(m[0][1], ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, strings.Trim(v, `"`))
		}
	}
	return out
}

// smoke.audit reads the free space of the OpenBao audit volume with df in an
// OpenBao pod, as the deployer's per-run identity. Stage 3 grants the
// deployer group exactly that: create on pods/exec, in namespace openbao,
// for the OpenBao pods only (the pods the pod proxy Role names), and it
// applies the grant with OpenBao's release.
func TestDeployerMayExecOnlyIntoTheOpenBaoPods(t *testing.T) {
	data, err := os.ReadFile("../../tofu/stage3-foundation/openbao.tf")
	if err != nil {
		t.Fatal(err)
	}
	tf := string(data)
	role := tfBlock(t, tf, "kubernetes_role_v1", "openbao_exec")
	if n := strings.Count(role, "rule {"); n != 1 {
		t.Errorf("%d rules, want one", n)
	}
	if !strings.Contains(role, "module.openbao_namespace.name") {
		t.Error("the Role is not in namespace openbao")
	}
	if got := tfList(t, role, "api_groups"); !slices.Equal(got, []string{""}) {
		t.Errorf("api_groups %q, want the core group", got)
	}
	if got := tfList(t, role, "resources"); !slices.Equal(got, []string{"pods/exec"}) {
		t.Errorf("resources %q, want pods/exec", got)
	}
	if got := tfList(t, role, "verbs"); !slices.Equal(got, []string{"create"}) {
		t.Errorf("verbs %q, want create", got)
	}
	var pods []string
	for _, n := range tfList(t, tfBlock(t, tf, "kubernetes_role_v1", "openbao_proxy"), "resource_names") {
		pods = append(pods, strings.Split(n, ":")[1])
	}
	if got := tfList(t, role, "resource_names"); len(got) == 0 || !slices.Equal(got, pods) {
		t.Errorf("resource_names %q, want the OpenBao pods %q", got, pods)
	}

	binding := tfBlock(t, tf, "kubernetes_role_binding_v1", "openbao_exec")
	for _, want := range []string{"kubernetes_role_v1.openbao_exec.metadata[0].name", "local.deployer_group", "module.openbao_namespace.name"} {
		if !strings.Contains(binding, want) {
			t.Errorf("the RoleBinding does not use %s", want)
		}
	}
	for _, target := range []string{"kubernetes_role_v1.openbao_exec", "kubernetes_role_binding_v1.openbao_exec"} {
		if !slices.Contains(stages.Stage3BootstrapTargets, target) {
			t.Errorf("stage 3 does not apply %s", target)
		}
	}
}
