// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// fakeTool writes an executable shell script standing for a command-line
// tool; it appends its arguments to log and runs body.
func fakeTool(t *testing.T, name, body string) (bin, log string) {
	t.Helper()
	dir := t.TempDir()
	bin, log = filepath.Join(dir, name), filepath.Join(dir, name+".log")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + log + "'\nenv | grep -E '^(ANSIBLE_|TF_|KUBE_CONFIG_PATH|OFFICINA_)' | sort >> '" + log + "'\n" + body + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, log
}

func readLog(t *testing.T, log string) string {
	t.Helper()
	b, err := os.ReadFile(log)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(b)
}

func TestInventoryPinsHostKeys(t *testing.T) {
	cfg := labConfig()
	dir := filepath.Join(t.TempDir(), "run")
	p, err := stages.WriteInventory(cfg, dir, "/run/secrets/key", "/etc/officina/known_hosts", "/etc/officina/ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("inventory mode %v", fi.Mode())
	}
	var inv map[string]map[string]map[string]any
	if err := yaml.Unmarshal(data, &inv); err != nil {
		t.Fatal(err)
	}
	vars := inv["all"]["vars"]
	if !strings.Contains(vars["ansible_ssh_common_args"].(string), "StrictHostKeyChecking=yes") ||
		!strings.Contains(vars["ansible_ssh_common_args"].(string), "UserKnownHostsFile=/etc/officina/known_hosts") {
		t.Errorf("host keys are not checked: %v", vars["ansible_ssh_common_args"])
	}
	if vars["officina_ca_certificate"] != "/etc/officina/ca.crt" || vars["officina_first_server"] != cfg.Servers[0].Hostname ||
		vars["ansible_ssh_private_key_file"] != "/run/secrets/key" || vars["officina_dns_zone"] != cfg.Lab.DNSZone {
		t.Errorf("inventory vars %v", vars)
	}
	hosts := inv["all"]["children"]["servers"].(map[string]any)["hosts"].(map[string]any)
	if len(hosts) != len(cfg.Servers) {
		t.Errorf("hosts %v", hosts)
	}
	if _, err := stages.WriteInventory(cfg, "/proc/officina-not-writable", "k", "h", "c"); err == nil {
		t.Error("an inventory was written where no directory can be created")
	}
}

func TestAnsibleRunner(t *testing.T) {
	ctx := context.Background()
	probe := `{"plays": [{"play": {"name": "Unseal key state"}, "tasks": [{"task": {"name": "Probe the unseal key file"}, "hosts": {"node1": {"stat": {"exists": false}}}}]}], "stats": {}}`
	bin, log := fakeTool(t, "ansible-playbook", `case "$*" in
  *unseal-key-state.yml*) echo '`+probe+`'; exit "${OFFICINA_PROBE_EXIT:-0}";;
  *--check*) echo '{"plays": [], "stats": {}}'; exit "${OFFICINA_CHECK_EXIT:-0}";;
esac
echo "fatal: [node2]: UNREACHABLE" >&2
exit "${OFFICINA_RUN_EXIT:-0}"`)
	vars := filepath.Join(t.TempDir(), "unseal-vars.json")
	a := stages.Ansible{Binary: bin, Playbook: "/usr/share/officina/bootloader/ansible/site.yml", Inventory: "/run/officina/x/inventory.yaml", TempDir: "/run/officina/x/ansible", ExtraVarsFile: vars}

	out, err := a.Check(ctx, stages.Stage1Name)
	if err != nil || !strings.Contains(string(out), "plays") {
		t.Fatalf("check: %s %v", out, err)
	}
	l := readLog(t, log)
	for _, want := range []string{"--check --diff", "ANSIBLE_HOST_KEY_CHECKING=True", "ANSIBLE_PIPELINING=True", "ANSIBLE_STDOUT_CALLBACK=ansible.posix.json", "ANSIBLE_LOCAL_TEMP=/run/officina/x/ansible"} {
		if !strings.Contains(l, want) {
			t.Errorf("check mode without %q:\n%s", want, l)
		}
	}
	if strings.Contains(l, "--extra-vars") {
		t.Error("the unseal variables were passed although the file does not exist")
	}
	// Exit 2 reports failed hosts in the JSON report; other failures are errors.
	t.Setenv("OFFICINA_CHECK_EXIT", "2")
	if _, err := a.Check(ctx, stages.Stage1Name); err != nil {
		t.Errorf("failed hosts: %v", err)
	}
	t.Setenv("OFFICINA_CHECK_EXIT", "4")
	if _, err := a.Check(ctx, stages.Stage1Name); err == nil {
		t.Error("an ansible failure passed")
	}
	if out, err := a.Check(ctx, "stage2"); err != nil || !strings.Contains(string(out), `"plays": []`) {
		t.Errorf("a stage without a playbook: %s %v", out, err)
	}

	if err := os.WriteFile(vars, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Run(ctx, "node1"); err != nil {
		t.Fatal(err)
	}
	l = readLog(t, log)
	if !strings.Contains(l, "--limit node1 --extra-vars @"+vars) {
		t.Errorf("run without the limit and the unseal variables:\n%s", l)
	}
	t.Setenv("OFFICINA_RUN_EXIT", "1")
	if err := a.Run(ctx, ""); err == nil || !strings.Contains(err.Error(), "UNREACHABLE") {
		t.Errorf("a failed run names the last line: %v", err)
	}

	keys, err := a.UnsealKeyState(ctx)
	if err != nil || len(keys) != 1 || keys[0].Host != "node1" || keys[0].Present {
		t.Errorf("probe: %+v %v", keys, err)
	}
	if !strings.Contains(readLog(t, log), "/usr/share/officina/bootloader/ansible/unseal-key-state.yml") {
		t.Error("the probe playbook is not next to site.yml")
	}
	t.Setenv("OFFICINA_PROBE_EXIT", "3")
	if _, err := a.UnsealKeyState(ctx); err == nil {
		t.Error("a failed probe passed")
	}
}

// stage1Ansible records the hosts each run is limited to.
type stage1Ansible struct {
	check  []byte
	limits []string
	fail   string
}

func (a *stage1Ansible) Check(context.Context, string) ([]byte, error) { return a.check, nil }

func (a *stage1Ansible) Run(_ context.Context, limit string) error {
	a.limits = append(a.limits, limit)
	if limit == a.fail {
		return errors.New("ansible-playbook: exit 2")
	}
	return nil
}

func readyCluster(nodes, etcd int) *fake.Clientset {
	var objs []runtime.Object
	for i := range nodes {
		objs = append(objs, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node" + string(rune('1'+i))},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}})
	}
	for i := range etcd {
		objs = append(objs, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "etcd-node" + string(rune('1'+i)), Namespace: "kube-system", Labels: map[string]string{"component": "etcd"}},
			Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}}})
	}
	return fake.NewClientset(objs...)
}

func newStage1(t *testing.T, ans *stage1Ansible, kube kubernetes.Interface) (*stages.Stage1, *fakeApplier, string) {
	t.Helper()
	state := t.TempDir()
	app := &fakeApplier{log: &eventLog{}}
	now := func() time.Time { return time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC) }
	return &stages.Stage1{
		Config:  labConfig(),
		Ansible: ans,
		Kube: func(context.Context) (kubernetes.Interface, error) {
			if kube == nil {
				return nil, errors.New("the API server does not answer")
			}
			return kube, nil
		},
		Applier:      app,
		Addons:       addonOptions(t, ""),
		State:        stages.NewInstallStateStore(state, now),
		ReadyTimeout: 50 * time.Millisecond,
		Now:          now,
	}, app, state
}

func TestStage1AppliesCiliumBeforeJoiningServers(t *testing.T) {
	ans := &stage1Ansible{check: []byte(`{"plays": [], "stats": {}}`)}
	s1, app, state := newStage1(t, ans, readyCluster(3, 3))
	if s1.Number() != 1 || s1.Name() != stages.Stage1Name {
		t.Errorf("stage %d %s", s1.Number(), s1.Name())
	}
	if err := s1.Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}}); err != nil {
		t.Fatal(err)
	}
	first := s1.Config.Servers[0].Hostname
	if len(ans.limits) != 2 || ans.limits[0] != first || ans.limits[1] != "servers:!"+first {
		t.Errorf("ansible runs %v", ans.limits)
	}
	rendered, err := stages.RenderAddons(s1.Addons)
	if err != nil {
		t.Fatal(err)
	}
	if len(app.applied) != len(rendered) {
		t.Fatalf("applied %d of %d add-ons", len(app.applied), len(rendered))
	}
	if st := readJSON(t, filepath.Join(state, stages.InstallStateFile)); st["clusterCreatedAt"] == nil {
		t.Errorf("cluster creation not recorded: %v", st)
	}
}

func readJSON(t *testing.T, p string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestStage1RunsOnlyPlannedChanges(t *testing.T) {
	sample, err := os.ReadFile("../../../conformance/testdata/plan/fresh/ansible-stage1.json")
	if err != nil {
		t.Fatal(err)
	}
	ans := &stage1Ansible{check: sample}
	s1, _, _ := newStage1(t, ans, readyCluster(3, 3))
	changes, err := s1.Changes(context.Background())
	if err != nil || len(changes) == 0 {
		t.Fatalf("changes %v %v", changes, err)
	}
	err = s1.Run(context.Background(), &stages.RunContext{Plan: &planner.Plan{}})
	var unplanned *stages.UnplannedChangeError
	if !errors.As(err, &unplanned) {
		t.Errorf("an unplanned change: %v", err)
	}
	if len(ans.limits) != 0 {
		t.Errorf("ansible ran before the plan admitted its changes: %v", ans.limits)
	}
	plan := &planner.Plan{}
	plan.Infrastructure.Changes = changes
	reg, err := stages.NewRegistry(s1)
	if err != nil {
		t.Fatal(err)
	}
	res, err := reg.Run(context.Background(), plan)
	// Stage 2 is not registered here: the run stops after stage 1.
	var notIn *stages.NotInReleaseError
	if !errors.As(err, &notIn) || notIn.After != 1 {
		t.Errorf("planned changes: %v", err)
	}
	if len(res.Applied.Infrastructure) != len(changes) || len(ans.limits) != 2 {
		t.Errorf("applied %d of %d planned changes; ansible runs %v", len(res.Applied.Infrastructure), len(changes), ans.limits)
	}
	ans.check = []byte("not json")
	if _, err := s1.Changes(context.Background()); err == nil {
		t.Error("an invalid check-mode report passed")
	}
}

func TestStage1Failures(t *testing.T) {
	ctx := context.Background()
	empty := []byte(`{"plays": [], "stats": {}}`)
	first := labConfig().Servers[0].Hostname

	ans := &stage1Ansible{check: empty, fail: first}
	s1, app, _ := newStage1(t, ans, readyCluster(3, 3))
	if err := s1.Apply(ctx); err == nil || !strings.Contains(err.Error(), "first server") {
		t.Errorf("first server: %v", err)
	}
	if len(app.applied) != 0 {
		t.Error("add-ons applied after the first server failed")
	}

	ans = &stage1Ansible{check: empty, fail: "servers:!" + first}
	s1, _, _ = newStage1(t, ans, readyCluster(3, 3))
	if err := s1.Apply(ctx); err == nil || !strings.Contains(err.Error(), "joining servers") {
		t.Errorf("joining servers: %v", err)
	}

	s1, _, _ = newStage1(t, &stage1Ansible{check: empty}, nil)
	if err := s1.Apply(ctx); err == nil || !strings.Contains(err.Error(), "first API server") {
		t.Errorf("no API server: %v", err)
	}

	s1, _, _ = newStage1(t, &stage1Ansible{check: empty}, readyCluster(2, 3))
	if err := s1.Apply(ctx); err == nil || !strings.Contains(err.Error(), "2 nodes Ready, 3 etcd members healthy") {
		t.Errorf("a two-node cluster: %v", err)
	}

	s1, _, _ = newStage1(t, &stage1Ansible{check: empty}, readyCluster(3, 3))
	s1.Addons.Lock = nil
	if err := s1.Apply(ctx); err == nil {
		t.Error("add-ons rendered without a lock")
	}
}

func TestWaitClusterReady(t *testing.T) {
	ctx := context.Background()
	if err := stages.WaitClusterReady(ctx, readyCluster(3, 3), time.Second, time.Millisecond); err != nil {
		t.Errorf("ready cluster: %v", err)
	}
	if err := stages.WaitClusterReady(ctx, readyCluster(3, 1), 20*time.Millisecond, time.Millisecond); err == nil || !strings.Contains(err.Error(), "1 etcd members") {
		t.Errorf("one etcd member: %v", err)
	}
}
