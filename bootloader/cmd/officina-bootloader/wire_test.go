// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote/remotetest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// repoLayout points the image paths at the repository and the run root at a
// temporary directory for one test.
func repoLayout(t *testing.T) string {
	t.Helper()
	saved := []string{componentLock, addonsDir, tofuDir, runRoot, managedSecretsFile, profilesDir}
	t.Cleanup(func() {
		componentLock, addonsDir, tofuDir, runRoot, managedSecretsFile, profilesDir = saved[0], saved[1], saved[2], saved[3], saved[4], saved[5]
	})
	componentLock, addonsDir = repoLock, "../../addons"
	profilesDir = "../../../charts/officina-sdv/profiles"
	managedSecretsFile = "../../../charts/platform/handshake/managed-secrets.yaml"
	tofuDir, runRoot = t.TempDir(), t.TempDir()
	return runRoot
}

func labConfig(t *testing.T) *config.Config {
	t.Helper()
	data, err := os.ReadFile("../../../conformance/testdata/config/valid/lab.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(data, config.Defaults{GitRevision: "0123456789abcdef0123456789abcdef01234567"})
	if err != nil {
		t.Fatal(err)
	}
	// An address literal: resolving it needs no name server.
	cfg.Git.URL = "https://192.0.2.80/officina-sdv/officina-sdv.git"
	return cfg
}

// freshCredential is the credential of a lab whose servers have only an
// operating system.
func freshCredential(cfg *config.Config) *clusterCredential {
	ssh := &remotetest.Fake{}
	ssh.On("", ".*", remote.Result{ExitCode: 1})
	return &clusterCredential{transport: ssh, cfg: cfg, runID: s3RunID}
}

func TestWireFillsTheProductionDependencies(t *testing.T) {
	root := repoLayout(t)
	e := newLabEnv(t, "fresh", true)
	cfg := labConfig(t)
	d := deps{fsRoot: e.root, transport: e.ssh}
	if err := wire(&d, cfg, s3RunID); err != nil {
		t.Fatal(err)
	}
	ans, ok := d.ansible.(stages.Ansible)
	if !ok {
		t.Fatalf("ansible %T", d.ansible)
	}
	if ans.Inventory != filepath.Join(root, s3RunID, "inventory.yaml") || ans.ExtraVarsFile != filepath.Join(root, s3RunID, unsealVarsFile) {
		t.Errorf("ansible %+v", ans)
	}
	inv, err := os.ReadFile(ans.Inventory)
	if err != nil || !strings.Contains(string(inv), filepath.Join(e.root, "etc/officina/ca.crt")) {
		t.Errorf("inventory without the lab CA: %v", err)
	}
	if _, ok := d.tofu.(lazyTofu); !ok {
		t.Errorf("tofu %T", d.tofu)
	}
	if _, ok := d.addons.(lazyAddons); !ok {
		t.Errorf("addons %T", d.addons)
	}
	if _, ok := d.gitops.(noGitOps); !ok {
		t.Errorf("gitops %T", d.gitops)
	}
	if d.cluster == nil || d.kube == nil || d.preflight == nil || d.stateDir != defaultStateDir || d.now == nil || d.stdout == nil {
		t.Error("a dependency was left unset")
	}
	if _, err := d.signIn(context.Background()); !errors.Is(err, errNoIdentityProvider) {
		t.Errorf("sign-in before the identity provider: %v", err)
	}
	if _, err := d.kube(context.Background()); !errors.Is(err, errNoCluster) {
		t.Errorf("a fresh lab has no cluster: %v", err)
	}

	// Without a transport, the SSH transport is built from the configured
	// key and known hosts.
	d = deps{fsRoot: e.root}
	if err := wire(&d, cfg, s3RunID); err != nil || d.transport == nil {
		t.Errorf("SSH transport: %v", err)
	}
	d = deps{fsRoot: t.TempDir()}
	if err := wire(&d, cfg, s3RunID); err == nil {
		t.Error("an SSH transport without its key was built")
	}
}

func TestFreshCredential(t *testing.T) {
	creds := freshCredential(labConfig(t))
	ctx := context.Background()
	if _, err := creds.client(ctx); !errors.Is(err, errNoCluster) {
		t.Errorf("client: %v", err)
	}
	if kc := creds.kubeconfig(ctx); kc != "" {
		t.Errorf("kubeconfig %q", kc)
	}
	if _, err := creds.dynamic(ctx); !errors.Is(err, errNoCluster) {
		t.Errorf("dynamic: %v", err)
	}
	if creds.cachedClient() != nil || creds.cachedKubeconfig() != "" {
		t.Error("a fresh lab has no cached credential")
	}
	mod := lazyTofuModule{creds: creds}
	if _, err := mod.PlanWith(ctx, "stage2", filepath.Join(t.TempDir(), "p"), nil); !errors.Is(err, errNoCluster) {
		t.Errorf("plan: %v", err)
	}
	if _, err := mod.PlanTargets(ctx, "stage3", filepath.Join(t.TempDir(), "p"), nil, nil, nil); !errors.Is(err, errNoCluster) {
		t.Errorf("targeted plan: %v", err)
	}
	if err := mod.ApplyEnv(ctx, "stage3", "p", nil); !errors.Is(err, errNoCluster) {
		t.Errorf("apply: %v", err)
	}
	if err := mod.Apply(ctx, "stage2", "p"); !errors.Is(err, errNoCluster) {
		t.Errorf("apply: %v", err)
	}
	if err := (lazyApplier{creds: creds}).ServerSideApply(ctx, nil, stages.FieldManager); err == nil {
		t.Error("applied without a cluster credential")
	}
	if fails := creds.transport.(*remotetest.Fake).Writes(); len(fails) > 0 {
		t.Errorf("writes on a server: %v", fails)
	}
}

func TestInstalledCredentialModules(t *testing.T) {
	repoLayout(t)
	cfg := labConfig(t)
	kube := fake.NewClientset()
	creds := &clusterCredential{cfg: cfg, runID: s3RunID, kube: kube, cred: &identity.Credential{Kubeconfig: filepath.Join(t.TempDir(), "kubeconfig")}}
	ctx := context.Background()
	if c, err := creds.client(ctx); err != nil || c != kube {
		t.Errorf("client: %v", err)
	}
	if creds.cachedClient() != kube || creds.cachedKubeconfig() == "" {
		t.Error("the held credential is not cached")
	}
	mod := lazyTofuModule{creds: creds}
	planDir := filepath.Join(t.TempDir(), "run", "tofu")
	// The stage modules are not in this test's image: no changes.
	for _, stage := range []string{"stage2", "stage3"} {
		out, err := mod.PlanWith(ctx, stage, filepath.Join(planDir, stage+".plan"), nil)
		if err != nil || !strings.Contains(string(out), `"resource_changes": []`) {
			t.Errorf("%s plan: %s %v", stage, out, err)
		}
		out, err = mod.PlanTargets(ctx, stage, filepath.Join(planDir, stage+"-t.plan"), nil, []string{"x"}, nil)
		if err != nil || !strings.Contains(string(out), `"resource_changes": []`) {
			t.Errorf("%s targeted plan: %s %v", stage, out, err)
		}
	}
	if fi, err := os.Stat(planDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("plan directory: %v %v", fi, err)
	}
	if err := mod.ApplyEnv(ctx, "stage9", "p", nil); err == nil || !strings.Contains(err.Error(), notInRelease) {
		t.Errorf("apply of a stage not in this release: %v", err)
	}
	if err := mod.Apply(ctx, "stage9", "p"); err == nil {
		t.Error("apply of a stage not in this release passed")
	}
}

func TestTofuInputsForThePlan(t *testing.T) {
	repoLayout(t)
	cfg := labConfig(t)
	ctx := context.Background()
	creds := freshCredential(cfg)

	vars, err := tofuInputs(ctx, creds, "", cfg, stages.Stage2Name)
	if err != nil || vars["dns_zone"] == nil {
		t.Errorf("stage 2 inputs: %v %v", vars, err)
	}
	vars, err = tofuInputs(ctx, creds, "", cfg, stages.Stage3Name)
	if err != nil {
		t.Fatal(err)
	}
	// A plan sees stage 3 as installed: every image signed, the GitOps
	// releases present.
	if vars["install_gitops"] != true || vars["signing_public_key"] != "" {
		t.Errorf("stage 3 inputs %v %v", vars["install_gitops"], vars["signing_public_key"])
	}
	if c, _ := vars["git_host_cidrs"].([]string); len(c) != 1 || c[0] != "192.0.2.80/32" {
		t.Errorf("Git host CIDRs %v", vars["git_host_cidrs"])
	}
	if vars, err := tofuInputs(ctx, creds, "", cfg, "stage9"); err != nil || vars != nil {
		t.Errorf("a stage without a module: %v %v", vars, err)
	}
	out, err := lazyTofu{creds: creds, cfg: cfg}.Plan(ctx, stages.Stage3Name, filepath.Join(t.TempDir(), "p.plan"))
	if err != nil || !strings.Contains(string(out), "resource_changes") {
		t.Errorf("fresh-lab plan: %s %v", out, err)
	}

	bad := *cfg
	bad.Git.URL = "not a url"
	if _, err := tofuInputs(ctx, creds, "", &bad, stages.Stage3Name); err == nil {
		t.Error("a Git URL without a host passed")
	}
	componentLock = filepath.Join(t.TempDir(), "absent.yaml")
	if _, err := tofuInputs(ctx, creds, "", cfg, stages.Stage2Name); err == nil {
		t.Error("inputs without the lock")
	}
	if _, err := (lazyAddons{creds: creds, cfg: cfg}).Diff(ctx); err == nil {
		t.Error("add-on diff without the lock")
	}
}

func TestPublishedSigningKey(t *testing.T) {
	ctx := context.Background()
	if k, err := publishedSigningKey(ctx, nil); k != "" || err != nil {
		t.Errorf("fresh lab: %q %v", k, err)
	}
	kube := fake.NewClientset()
	if k, err := publishedSigningKey(ctx, kube); k != "" || err != nil {
		t.Errorf("before the secret store: %q %v", k, err)
	}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: openbao.SigningKeyConfigMap, Namespace: systemNS}, Data: map[string]string{openbao.SigningKeyField: signingPEM}}
	if _, err := kube.CoreV1().ConfigMaps(systemNS).Create(ctx, cm, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if k, err := publishedSigningKey(ctx, kube); k != signingPEM || err != nil {
		t.Errorf("published: %q %v", k, err)
	}
}

func TestAddonDiffOnAFreshLab(t *testing.T) {
	repoLayout(t)
	// The add-on fixtures of the stages package, with their own lock (the
	// image build places the upstream manifests next to the definitions).
	addonsDir = "../../internal/stages/testdata/addons"
	componentLock = filepath.Join(addonsDir, "lock.yaml")
	cfg := labConfig(t)
	out, err := lazyAddons{creds: freshCredential(cfg), cfg: cfg}.Diff(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "diff -u -N") || !strings.Contains(string(out), "Deployment") {
		t.Errorf("every add-on object is new on a fresh lab:\n%.300s", out)
	}
	if b, err := (noGitOps{}).Diff(context.Background(), "x"); err != nil || !strings.Contains(string(b), "items") {
		t.Errorf("GitOps diff without the engine: %s %v", b, err)
	}
	if b, err := (noGitOps{}).RootApplications(context.Background(), "x"); err != nil || b != nil {
		t.Errorf("root applications without the engine: %s %v", b, err)
	}
}

func TestProductionStages(t *testing.T) {
	repoLayout(t)
	f := newStage3Fixture(t)
	s := f.sess
	ctx := context.Background()
	if _, err := productionStages(s); err == nil {
		t.Error("the stages were built without the production Ansible runner")
	}
	s.d.ansible = stages.Ansible{Playbook: "site.yml", ExtraVarsFile: filepath.Join(t.TempDir(), unsealVarsFile)}
	s.d.fsRoot = t.TempDir()
	ss, err := productionStages(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != 5 || ss[0].Number() != 1 || ss[1].Number() != 2 || ss[2].Number() != 3 || ss[3].Number() != 4 {
		t.Fatalf("stages %v", ss)
	}
	if _, ok := ss[4].(stage5Slot); !ok {
		t.Errorf("stage 5 is %T, want the slot of the run's stage 5", ss[4])
	}
	if st4 := ss[3].(*stages.Stage4); st4.Dynamic == nil || st4.Config != f.cfg {
		t.Errorf("stage 4 %+v", st4)
	}
	st1 := ss[0].(*stages.Stage1)
	if st1.Unseal == nil || st1.State == nil || st1.Applier == nil {
		t.Errorf("stage 1 %+v", st1)
	}
	if done, err := st1.Unseal.HandedOver(ctx); err != nil || !done {
		t.Errorf("the fixture's lab recorded its hand-over: %v %v", done, err)
	}
	st2 := ss[1].(*stages.Stage2)
	// The CA files are not in this test's container file system.
	if _, _, err := st2.ReadCA(); err == nil {
		t.Error("the CA was read from an absent file")
	}
	if err := st2.GatewayTLS(ctx); err == nil {
		t.Error("the gateway check passed without the CA")
	}
	// Certificates are read through the dynamic client with the run's
	// credential; the fake API server has none.
	if ready, err := st2.CertificateReady(ctx, "officina-gateway", "wildcard"); err != nil || ready {
		t.Errorf("certificate: %v %v", ready, err)
	}

	writeFile(t, filepath.Join(s.d.fsRoot, f.cfg.CertificateAuthority.Certificate), f.caPEM, 0o644)
	if _, _, err := st2.ReadCA(); err == nil || strings.Contains(err.Error(), "lab-ca-key") {
		t.Errorf("an absent CA key: %v", err)
	}
	writeFile(t, filepath.Join(s.d.fsRoot, f.cfg.CertificateAuthority.PrivateKey.Path), []byte("key"), 0o600)
	if cert, key, err := st2.ReadCA(); err != nil || !bytes.Equal(cert, f.caPEM) || string(key) != "key" {
		t.Errorf("CA: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := st2.GatewayTLS(cctx); err == nil {
		t.Error("the gateway answered on a cancelled context")
	}

	// A fresh lab: no hand-over can be recorded yet.
	s.d.cluster = freshCredential(f.cfg)
	ss, err = productionStages(s)
	if err != nil {
		t.Fatal(err)
	}
	if done, err := ss[0].(*stages.Stage1).Unseal.HandedOver(ctx); err != nil || done {
		t.Errorf("fresh lab hand-over: %v %v", done, err)
	}
	if _, err := ss[1].(*stages.Stage2).CertificateReady(ctx, "a", "b"); !errors.Is(err, errNoCluster) {
		t.Errorf("certificate on a fresh lab: %v", err)
	}

	componentLock = filepath.Join(t.TempDir(), "absent.yaml")
	if _, err := productionStages(s); err == nil {
		t.Error("the stages were built without the lock")
	}
}

func TestPostRenderCommand(t *testing.T) {
	run := func(args []string, in string) (string, error) {
		c := postRenderCommand()
		var out bytes.Buffer
		c.SetArgs(args)
		c.SetIn(strings.NewReader(in))
		c.SetOut(&out)
		c.SetErr(&out)
		err := c.Execute()
		return out.String(), err
	}
	manifest := `apiVersion: apps/v1
kind: StatefulSet
metadata: {name: openbao, namespace: openbao}
spec:
  template:
    spec:
      containers:
        - name: openbao
          image: example
`
	out, err := run([]string{"openbao-unseal"}, manifest)
	if err != nil || !strings.Contains(out, stages.OpenBaoUnsealStorageClass) {
		t.Errorf("post-render: %v\n%s", err, out)
	}
	var ee *exitError
	if _, err := run([]string{"unknown"}, manifest); !errors.As(err, &ee) || ee.code != exitConfig {
		t.Errorf("unknown post-renderer: %v", err)
	}
	if _, err := run([]string{"openbao-unseal"}, "kind: [unclosed"); !errors.As(err, &ee) || ee.code != exitInternal {
		t.Errorf("invalid input: %v", err)
	}
}

func TestTerminalSharesNeedATerminal(t *testing.T) {
	ctx := context.Background()
	if _, err := (terminalShares{}).ReadShares(ctx, openbao.RecoverySet, 3); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Errorf("no input: %v", err)
	}
	f, err := os.CreateTemp(t.TempDir(), "shares")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := (terminalShares{in: f, out: &bytes.Buffer{}}).ReadShares(ctx, openbao.RecoverySet, 3); err == nil {
		t.Error("shares were read from a file")
	}
}

func TestSecretsNeverPrinted(t *testing.T) {
	c := s3Credentials{AccessKey: "AKID", SecretKey: "very-secret", SessionToken: "session-token"}
	if s := c.String(); strings.Contains(s, "very-secret") || strings.Contains(s, "session-token") || !strings.Contains(s, "AKID") {
		t.Errorf("credentials print as %q", s)
	}
	ee := &exitError{code: exitConfig, msg: "configuration file lab.yaml does not exist"}
	if ee.Error() != ee.msg {
		t.Errorf("exit error %q", ee.Error())
	}
}
