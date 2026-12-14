// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo/buildinfotest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const existingAPIServer = "https://127.0.0.1:6443"

// writeAdminKubeconfig writes the administrator kubeconfig of an existing
// cluster below root, as kind writes it.
func writeAdminKubeconfig(t *testing.T, root string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kubernetes"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	kc := "apiVersion: v1\nkind: Config\nclusters:\n- name: kind-officina-lab0\n  cluster:\n    server: " + existingAPIServer +
		"\n    certificate-authority-data: " + ca + "\ncontexts:\n- name: kind-officina-lab0\n  context: {cluster: kind-officina-lab0, user: admin}\n" +
		"current-context: kind-officina-lab0\nusers:\n- name: admin\n  user: {token: admin-token}\n"
	writeFile(t, filepath.Join(root, "run/secrets/officina/kubeconfig"), []byte(kc), 0o600)
}

// existingLab loads the existing-cluster lab configuration and writes the
// kubeconfig it names below a new root.
func existingLab(t *testing.T) (*config.Config, string) {
	t.Helper()
	data, err := os.ReadFile("../../../conformance/testdata/config/valid/lab-existing-cluster.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(data, config.Defaults{GitRevision: "0123456789abcdef0123456789abcdef01234567"})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Git.URL = "https://192.0.2.80/officina-sdv/officina-sdv.git"
	root := t.TempDir()
	writeAdminKubeconfig(t, root)
	return cfg, root
}

// With existingCluster, wire builds no SSH transport, no inventory and no
// reset playbook: the run's credential comes from the CSR API with the
// administrator kubeconfig, and the reset only says how to delete the
// cluster.
func TestWireExistingCluster(t *testing.T) {
	repoLayout(t)
	cfg, root := existingLab(t)
	var out bytes.Buffer
	d := deps{fsRoot: root, stateDir: t.TempDir(), stdout: &out}
	if err := wire(&d, cfg, s3RunID); err != nil {
		t.Fatal(err)
	}
	if d.transport != nil {
		t.Errorf("transport %T, want none on an existing cluster", d.transport)
	}
	if d.ansible != nil {
		t.Errorf("ansible %T, want none on an existing cluster", d.ansible)
	}
	if d.cluster == nil || d.cluster.obtain == nil || d.kube == nil || d.certificate == nil {
		t.Fatalf("cluster credential %+v", d.cluster)
	}
	if d.reset == nil {
		t.Fatal("no reset")
	}
	if err := d.reset(context.Background()); err != nil || !strings.Contains(out.String(), stages.ExistingClusterResetMessage) {
		t.Errorf("reset: %v, output %q", err, out.String())
	}
	if entries, _ := os.ReadDir(filepath.Join(runRoot, s3RunID)); len(entries) != 0 {
		t.Errorf("run directory %v, want no inventory", entries)
	}
}

// apply's stage 1 on an existing cluster is the existing-cluster stage, built
// from the administrator kubeconfig; the other stages are unchanged.
func TestProductionStagesExistingCluster(t *testing.T) {
	repoLayout(t)
	cfg, root := existingLab(t)
	d := deps{fsRoot: root, stateDir: t.TempDir()}
	if err := wire(&d, cfg, s3RunID); err != nil {
		t.Fatal(err)
	}
	s := &session{d: d, cfg: cfg, runID: s3RunID}
	ss, err := productionStages(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != 5 {
		t.Fatalf("stages %v", ss)
	}
	st1, ok := ss[0].(*stages.ExistingClusterStage1)
	if !ok {
		t.Fatalf("stage 1 is %T, want the existing-cluster stage", ss[0])
	}
	if st1.Config != cfg || st1.Credential == nil || st1.Connect == nil || st1.Ready == nil || st1.Render == nil || st1.Diff == nil || st1.State == nil ||
		st1.StateDir != d.stateDir || st1.RunID != s3RunID || st1.Terminal == nil {
		t.Errorf("stage 1 %+v", st1)
	}
	if _, ok := ss[1].(*stages.Stage2); !ok {
		t.Errorf("stage 2 is %T", ss[1])
	}
	// The add-on fixtures of the stages package, with their own lock (the
	// image build places the upstream manifests next to the definitions).
	addonsDir = "../../internal/stages/testdata/addons"
	fixtureLock, err := lock.Load(filepath.Join(addonsDir, "lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := existingClusterStage1(s, fixtureLock).Render(context.Background())
	if err != nil || len(rendered) == 0 {
		t.Errorf("add-ons %d: %v", len(rendered), err)
	}
	// Cilium reaches the API server by the control-plane node's name on
	// the kind network, not by the workstation's port of the kubeconfig.
	if v := addonLabValues(cfg); v["k8sServiceHost"] != "officina-lab0-control-plane" || v["k8sServicePort"] != apiServerPort {
		t.Errorf("add-on lab values %v", v)
	}
}

// plan's infrastructure diff on an existing cluster takes stage 1's changes
// from the existing-cluster stage; on servers it runs Ansible check mode and
// the add-on diff as before.
func TestPlanRunnersExistingCluster(t *testing.T) {
	repoLayout(t)
	addonsDir = "../../internal/stages/testdata/addons"
	componentLock = filepath.Join(addonsDir, "lock.yaml")
	cfg, root := existingLab(t)
	d := deps{fsRoot: root, stateDir: t.TempDir()}
	if err := wire(&d, cfg, s3RunID); err != nil {
		t.Fatal(err)
	}
	s := &session{d: d, cfg: cfg, runID: s3RunID, kube: fake.NewClientset()}
	r, err := s.planRunners("/plans")
	if err != nil {
		t.Fatal(err)
	}
	if r.Ansible != nil || r.Addons != nil || r.Stage1 == nil {
		t.Fatalf("runners %+v: want the existing-cluster stage 1 only", r)
	}
	changes, err := r.Stage1.Changes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var key bool
	for _, c := range changes {
		key = key || (c.Resource == "file/"+stages.ExistingClusterUnsealDir+"/"+stages.UnsealKeyFile && c.Action == planner.ActionCreate)
	}
	if !key {
		t.Errorf("changes %+v lack the unseal key", changes)
	}

	srv := labConfig(t)
	s = &session{d: deps{ansible: fakeAnsible{}, addons: fakeAddons{}}, cfg: srv, runID: s3RunID}
	if r, err = s.planRunners("/plans"); err != nil || r.Stage1 != nil || r.Ansible == nil || r.Addons == nil {
		t.Errorf("servers: %+v %v", r, err)
	}
}

// The first plan of an install cycle on an existing cluster is recorded on
// the state volume until stage 1 has recorded the cluster's creation.
func TestFirstPlanRecordedOnAnExistingCluster(t *testing.T) {
	cfg, _ := existingLab(t)
	e := newLabEnv(t, "zero-change", false)
	s := &session{d: e.fakeDeps(&bytes.Buffer{}, &bytes.Buffer{}), cfg: cfg, runID: s3RunID, kube: fake.NewClientset()}
	store := stages.NewInstallStateStore(e.state, s.d.now)
	if err := s.recordFirstPlan(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, ok, err := store.Load()
	if err != nil || !ok || st.FirstPlanAt == nil || st.LabName != "lab0" {
		t.Fatalf("install state %+v %v %v", st, ok, err)
	}
	if err := store.MarkClusterCreated("lab0"); err != nil {
		t.Fatal(err)
	}
	first := *st.FirstPlanAt
	s.d.now = func() time.Time { return first.Add(time.Hour) }
	if err := s.recordFirstPlan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st, _, _ = store.Load(); st.FirstPlanAt == nil || !st.FirstPlanAt.Equal(first) || st.ClusterCreatedAt == nil {
		t.Errorf("install state %+v: a plan after stage 1 started a new cycle", st)
	}
}

// plan's preflight on an existing cluster reads the cluster through the
// run's client and compares its nodes with the locked Kubernetes minor
// version (of the rke2 lock entry).
func TestPreflightReachesTheExistingCluster(t *testing.T) {
	repoLayout(t)
	cfg, root := existingLab(t)
	node := func(name, version string) *corev1.Node {
		return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}, Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			NodeInfo:   corev1.NodeSystemInfo{KubeletVersion: version}}}
	}
	kube := fake.NewClientset(node("officina-lab0-control-plane", "v1.36.1"), node("officina-lab0-worker", "v1.36.1"),
		node("officina-lab0-worker2", "v1.35.4"))
	env, err := runPreflight(context.Background(), preflightInput{Config: cfg, Kube: kube, FileRoot: root, StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var msgs []string
	for _, b := range env.ApplyBlockers {
		msgs = append(msgs, b.Name+": "+b.Reason)
	}
	all := strings.Join(msgs, "\n")
	if !strings.Contains(all, "preflight.existing-cluster") || !strings.Contains(all, "the locked minor version is 1.36") ||
		strings.Contains(all, "cannot be reached") {
		t.Errorf("apply blockers:\n%s", all)
	}
}

// destroy on an existing cluster exports and verifies, runs no reset, says
// how to delete the cluster, and deletes the installation record and the
// unseal-key directory.
func TestDestroyExistingCluster(t *testing.T) {
	repoLayout(t)
	e := newLabEnv(t, "zero-change", false)
	lab, err := os.ReadFile("../../../conformance/testdata/config/valid/lab-existing-cluster.yaml")
	if err != nil {
		t.Fatal(err)
	}
	lab = append(lab, []byte("git: {revision: "+buildinfotest.Revision+"}\n")...)
	writeFile(t, filepath.Join(e.root, "etc/officina/lab.yaml"), lab, 0o644)
	writeAdminKubeconfig(t, e.root)
	e.store.Put("officina-audit", "audit/deployer/2026/10/29/01JBQ7A0B1C2D3E4F5G6H7J8K9.ndjson", []byte(`{"action":"deployer.run-start"}`+"\n"))
	e.writeState("install-state.json", []byte(`{"labName":"lab0","firstPlanAt":"2026-10-29T08:00:00Z"}`))
	e.writeState(filepath.Join(stages.ExistingClusterUnsealDir, stages.UnsealKeyFile), []byte("key"))

	var out, errOut bytes.Buffer
	d := e.deps(&out, &errOut)
	d.reset = nil
	code := run([]string{"destroy", "--operator", "jdoe", "--confirm-lab", "lab0", "--export-to", "/export", "--config", "/etc/officina/lab.yaml"}, d)
	if code != exitOK {
		t.Fatalf("exit %d; stderr %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), stages.ExistingClusterResetMessage) {
		t.Errorf("stdout %q lacks the kind delete line", out.String())
	}
	if e.resets != 0 || len(e.ssh.Calls()) != 0 {
		t.Errorf("resets %d, SSH calls %d: want none", e.resets, len(e.ssh.Calls()))
	}
	for _, p := range []string{"install-state.json", "existing-cluster"} {
		if _, err := os.Stat(filepath.Join(e.state, p)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s kept: %v", p, err)
		}
	}
	if roots, _ := filepath.Glob(filepath.Join(e.root, "export", "officina-export-lab0-*")); len(roots) != 1 {
		t.Errorf("export directories %v", roots)
	}
}
