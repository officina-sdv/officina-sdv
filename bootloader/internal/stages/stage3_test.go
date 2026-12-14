// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"testing"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// targetedTofu answers each targeted plan from a script keyed by the phase
// file name and records the order of plans, applies and environments.
type targetedTofu struct {
	plans   map[string][]byte
	events  *[]string
	vars    map[string]map[string]any
	envs    map[string][]string
	applied []string
}

func (f *targetedTofu) PlanTargets(_ context.Context, _, planFile string, vars map[string]any, targets, env []string) ([]byte, error) {
	phase := strings.TrimSuffix(strings.TrimPrefix(planFile[strings.LastIndex(planFile, "/")+1:], "tofu-stage3-"), ".plan")
	*f.events = append(*f.events, "plan:"+phase)
	f.vars[phase] = vars
	f.envs[phase] = env
	if p, ok := f.plans[phase]; ok {
		return p, nil
	}
	return []byte(`{"resource_changes": []}`), nil
}

func (f *targetedTofu) ApplyEnv(_ context.Context, _, planFile string, env []string) error {
	phase := strings.TrimSuffix(strings.TrimPrefix(planFile[strings.LastIndex(planFile, "/")+1:], "tofu-stage3-"), ".plan")
	*f.events = append(*f.events, "apply:"+phase)
	f.applied = append(f.applied, phase)
	return nil
}

func step(events *[]string, name string, err error) func(context.Context) error {
	return func(context.Context) error {
		*events = append(*events, name)
		return err
	}
}

func newStage3(t *testing.T, plans map[string][]byte) (*stages.Stage3, *[]string, *targetedTofu, *string) {
	t.Helper()
	events := &[]string{}
	tofu := &targetedTofu{plans: plans, events: events, vars: map[string]map[string]any{}, envs: map[string][]string{}}
	kube := fake.NewClientset()
	var signingKey string
	s := &stages.Stage3{
		Config:  labConfig(),
		Lock:    repoLockFile(t),
		Files:   stages.Stage3Files{ModuleFiles: stages.ModuleFiles{ChartArchives: "/c", PostRender: "/bin/officina-bootloader"}, PlatformCharts: "/charts"},
		Kube:    func(context.Context) (kubernetes.Interface, error) { return kube, nil },
		Tofu:    tofu,
		PlanDir: "/run/officina/r1/tofu",
		Steps: stages.Stage3Steps{
			GenerateSecrets: func(ctx context.Context, _ kubernetes.Interface) error { return step(events, "secrets", nil)(ctx) },
			SecretEnv: func(context.Context, kubernetes.Interface) ([]string, error) {
				return []string{stages.HarborDatabasePasswordEnv + "=pw"}, nil
			},
			AdmissionFirst: func(context.Context, func() error) error {
				*events = append(*events, "admission")
				return nil
			},
			ConfigureOpenBao: func(context.Context, kubernetes.Interface) (string, error) {
				*events = append(*events, "openbao")
				return "PUBLIC KEY", nil
			},
			ConfigureHarbor: step(events, "harbor", nil),
			Promote:         step(events, "promote", nil),
			Repoint:         step(events, "repoint", nil),
			ReapplyStage2: func(context.Context) ([]planner.InfraChange, error) {
				*events = append(*events, "stage2")
				return nil, nil
			},
			WaitHealthy: func(context.Context, kubernetes.Interface) error {
				*events = append(*events, "healthy")
				return nil
			},
		},
		OnSigningKey: func(k string) { signingKey = k },
	}
	return s, events, tofu, &signingKey
}

func stage3Plan(resources ...string) *planner.Plan {
	p := planWith()
	for _, r := range resources {
		p.Infrastructure.Changes = append(p.Infrastructure.Changes, planner.InfraChange{Stage: "stage3", Resource: r, Action: "create"})
	}
	return p
}

func TestStage3RunsInOrder(t *testing.T) {
	plans := map[string][]byte{
		"system":     tofuPlanJSON(t, "kubernetes_service_account_v1.officina_bootloader=create"),
		"namespaces": tofuPlanJSON(t, "module.harbor_namespace.kubernetes_namespace_v1.this[0]=create"),
		"bootstrap":  tofuPlanJSON(t, "helm_release.openbao=create", "helm_release.harbor=create"),
		// The sidecar's signed reference updates the release created above.
		"foundation": tofuPlanJSON(t, "helm_release.openbao=update", "helm_release.argocd[0]=create"),
	}
	s, events, tofu, key := newStage3(t, plans)
	reg, _ := stages.NewRegistry(nopStage{1}, nopStage{2}, s)
	res, err := reg.Run(context.Background(), stage3Plan(
		"kubernetes_service_account_v1.officina_bootloader", "module.harbor_namespace.kubernetes_namespace_v1.this[0]",
		"helm_release.openbao", "helm_release.harbor", "helm_release.argocd[0]",
	))
	var nir *stages.NotInReleaseError
	if !errors.As(err, &nir) || nir.After != 3 {
		t.Fatalf("run: %v", err)
	}
	want := []string{
		"plan:system", "apply:system", "plan:namespaces", "apply:namespaces", "secrets", "admission",
		"plan:bootstrap", "apply:bootstrap", "openbao", "harbor", "promote", "repoint", "stage2",
		"plan:foundation", "apply:foundation", "healthy",
	}
	if !slices.Equal(*events, want) {
		t.Errorf("order\n got %v\nwant %v", *events, want)
	}
	if len(res.Applied.Infrastructure) != 5 {
		t.Errorf("applied %v", res.Applied.Infrastructure)
	}
	if *key != "PUBLIC KEY" {
		t.Errorf("signing key handed to the record: %q", *key)
	}
	// Bootstrap phases: GitOps releases off and the sidecar upstream; the
	// final phase: everything, with the signing key.
	if tofu.vars["bootstrap"]["install_gitops"] != false || tofu.vars["foundation"]["install_gitops"] != true {
		t.Errorf("install_gitops: bootstrap %v, foundation %v", tofu.vars["bootstrap"]["install_gitops"], tofu.vars["foundation"]["install_gitops"])
	}
	if tofu.vars["foundation"]["signing_public_key"] != "PUBLIC KEY" {
		t.Errorf("root application without the signing key")
	}
	sidecar := func(phase string) string {
		img := tofu.vars[phase]["images"].(map[string]any)["fluent-bit-image"].(map[string]any)
		return img["repository"].(string)
	}
	if strings.HasPrefix(sidecar("bootstrap"), "harbor.") || !strings.HasPrefix(sidecar("foundation"), "harbor.lab.example/officina-mirror/") {
		t.Errorf("sidecar image: bootstrap %s, foundation %s", sidecar("bootstrap"), sidecar("foundation"))
	}
	// The database password reaches OpenTofu only through the environment.
	if len(tofu.envs["bootstrap"]) != 1 || len(tofu.envs["system"]) != 0 {
		t.Errorf("environments %v", tofu.envs)
	}
	for _, v := range tofu.vars {
		if strings.Contains(string(mustJSON(t, v)), "=pw") {
			t.Error("a secret value is in the variables")
		}
	}
}

func TestStage3StopsBeforeAnUnplannedChange(t *testing.T) {
	plans := map[string][]byte{"bootstrap": tofuPlanJSON(t, "helm_release.openbao=create", "helm_release.extra=create")}
	s, events, tofu, _ := newStage3(t, plans)
	reg, _ := stages.NewRegistry(nopStage{1}, nopStage{2}, s)
	_, err := reg.Run(context.Background(), stage3Plan("helm_release.openbao"))
	var u *stages.UnplannedChangeError
	if !errors.As(err, &u) || u.Resource != "helm_release.extra" {
		t.Fatalf("run: %v", err)
	}
	if slices.Contains(tofu.applied, "bootstrap") || slices.Contains(*events, "openbao") {
		t.Errorf("continued after the refusal: %v", *events)
	}
	// An update of a resource that this run did not create needs the plan.
	plans = map[string][]byte{"foundation": tofuPlanJSON(t, "helm_release.openbao=update")}
	s, _, _, _ = newStage3(t, plans)
	reg, _ = stages.NewRegistry(nopStage{1}, nopStage{2}, s)
	if _, err := reg.Run(context.Background(), stage3Plan()); !errors.As(err, &u) {
		t.Errorf("unplanned update: %v", err)
	}
}

type artefactErr struct{}

func (artefactErr) Error() string { return "artefact example-app: critical findings" }
func (artefactErr) ExitCode() int { return 8 }

func TestStage3MirrorFailureStopsWithItsExit(t *testing.T) {
	s, events, tofu, _ := newStage3(t, nil)
	s.Steps.Promote = step(events, "promote", artefactErr{})
	reg, _ := stages.NewRegistry(nopStage{1}, nopStage{2}, s)
	_, err := reg.Run(context.Background(), stage3Plan())
	var ec interface{ ExitCode() int }
	if !errors.As(err, &ec) || ec.ExitCode() != 8 {
		t.Fatalf("run: %v", err)
	}
	if slices.Contains(*events, "repoint") || slices.Contains(tofu.applied, "foundation") {
		t.Errorf("an unsigned image was used: %v", *events)
	}
}

func TestStage3NeedsEveryStep(t *testing.T) {
	s, _, _, _ := newStage3(t, nil)
	s.Steps.Promote = nil
	s.Steps.Repoint = nil
	reg, _ := stages.NewRegistry(nopStage{1}, nopStage{2}, s)
	_, err := reg.Run(context.Background(), stage3Plan())
	if err == nil || !strings.Contains(err.Error(), "Promote, Repoint") {
		t.Errorf("missing steps: %v", err)
	}
}

func TestStage3Inputs(t *testing.T) {
	cfg := labConfig()
	cfg.Git.URL, cfg.Git.Revision = "https://git.example.org/officina-sdv.git", "0123456789abcdef0123456789abcdef01234567"
	v, err := stages.Stage3Inputs(cfg, repoLockFile(t), stages.Stage3Files{}, stages.Stage3Options{Signed: true, GitHostCIDRs: []string{"192.0.2.99/32"}})
	if err != nil {
		t.Fatal(err)
	}
	images := v["images"].(map[string]any)
	repo := func(n string) string { return images[n].(map[string]any)["repository"].(string) }
	if strings.HasPrefix(repo("openbao-image"), "harbor.") || strings.HasPrefix(repo("harbor-core"), "harbor.") {
		t.Error("a bootstrap exception uses the mirror")
	}
	for _, n := range []string{"external-secrets-image", "argocd-image", "argocd-redis", "fluent-bit-image"} {
		if !strings.HasPrefix(repo(n), "harbor.lab.example/officina-mirror/") {
			t.Errorf("%s: %s", n, repo(n))
		}
	}
	if v["git_revision"] != cfg.Git.Revision || v["install_gitops"] != true {
		t.Errorf("inputs %v", v)
	}
	// The lab values the root application passes to the wave charts.
	if v["ingress_address"] != cfg.Ingress.Address || v["evidence_retention_days"] != cfg.Evidence.RetentionDays ||
		v["secrets_max_age_days"] != cfg.Secrets.MaxAgeDays || v["administrator"].(map[string]any)["email"] != cfg.Administrator.Email {
		t.Errorf("lab values %v %v %v %v", v["ingress_address"], v["evidence_retention_days"], v["secrets_max_age_days"], v["administrator"])
	}
	// Every input is a variable of the module.
	tf, err := os.ReadFile("../../tofu/stage3-foundation/variables.tf")
	if err != nil {
		t.Fatal(err)
	}
	for k := range v {
		if !strings.Contains(string(tf), `variable "`+k+`"`) {
			t.Errorf("input %s is not a variable of the stage-3 module", k)
		}
	}
}

func TestGitHostCIDRs(t *testing.T) {
	resolve := func(_ context.Context, host string) ([]net.IPAddr, error) {
		if host != "git.example.org" {
			return nil, errors.New("unknown host")
		}
		return []net.IPAddr{{IP: net.ParseIP("192.0.2.7")}, {IP: net.ParseIP("2001:db8::7")}}, nil
	}
	got, err := stages.GitHostCIDRs(context.Background(), "https://git.example.org/officina-sdv.git", resolve)
	if err != nil || !slices.Equal(got, []string{"192.0.2.7/32", "2001:db8::7/128"}) {
		t.Errorf("cidrs %v %v", got, err)
	}
	if _, err := stages.GitHostCIDRs(context.Background(), "not a url", resolve); err == nil {
		t.Error("a URL without host passed")
	}
	if _, err := stages.GitHostCIDRs(context.Background(), "https://other.example.org/x", resolve); err == nil {
		t.Error("a failed resolution passed")
	}
}

func discardLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestHarborDatabaseEnv(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewClientset()
	if _, err := stages.EnsureHarborSecrets(ctx, kube, discardLog()); err != nil {
		t.Fatal(err)
	}
	if _, err := stages.EnsureArgoCDServerKey(ctx, kube, discardLog()); err != nil {
		t.Fatal(err)
	}
	env, err := stages.HarborDatabaseEnv(ctx, kube)
	if err != nil || len(env) != 1 || !strings.HasPrefix(env[0], stages.HarborDatabasePasswordEnv+"=") || len(env[0]) < len(stages.HarborDatabasePasswordEnv)+17 {
		t.Errorf("env %d entries, %v", len(env), err)
	}
	if _, err := stages.HarborDatabaseEnv(ctx, fake.NewClientset()); err == nil {
		t.Error("missing Secrets passed")
	}
}
