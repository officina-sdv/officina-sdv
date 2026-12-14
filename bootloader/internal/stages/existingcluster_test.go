// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo/buildinfotest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/destroy"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/preflight"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote/remotetest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const existingClusterRunID = "01JBQ5X3Z9K8M2N4P6R7T0V1W2"

func existingClusterConfig(t *testing.T) *config.Config {
	t.Helper()
	data, err := os.ReadFile("../../../conformance/testdata/config/valid/lab-existing-cluster.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(data, config.Defaults{GitRevision: strings.Repeat("a", 40)})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// signer is the cluster's client CA: it signs every approved CSR of the
// kube-apiserver-client signer, as the controller manager does.
type signer struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	pem  []byte
}

func newSigner(t *testing.T) *signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kind-ca"}, IsCA: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &signer{key: key, cert: cert, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (s *signer) sign(t *testing.T, csr *certv1.CertificateSigningRequest) []byte {
	t.Helper()
	block, _ := pem.Decode(csr.Spec.Request)
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	life := time.Duration(*csr.Spec.ExpirationSeconds) * time.Second
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: req.Subject, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(life), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.cert, req.PublicKey, s.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// adminCluster is the cluster as the administrator kubeconfig reaches it: it
// signs a CSR once it is approved.
func adminCluster(t *testing.T, s *signer) *fake.Clientset {
	t.Helper()
	admin := fake.NewClientset()
	admin.PrependReactor("update", "certificatesigningrequests", func(a k8stesting.Action) (bool, runtime.Object, error) {
		ua, ok := a.(k8stesting.UpdateAction)
		if !ok || ua.GetSubresource() != "approval" {
			return false, nil, nil
		}
		csr := ua.GetObject().(*certv1.CertificateSigningRequest).DeepCopy()
		approved := false
		for _, c := range csr.Status.Conditions {
			approved = approved || (c.Type == certv1.CertificateApproved && c.Status == corev1.ConditionTrue)
		}
		if approved {
			csr.Status.Certificate = s.sign(t, csr)
		}
		if err := admin.Tracker().Update(certv1.SchemeGroupVersion.WithResource("certificatesigningrequests"), csr, ""); err != nil {
			return true, nil, err
		}
		return true, csr, nil
	})
	return admin
}

type recordingApplier struct{ applied [][]byte }

func (a *recordingApplier) ServerSideApply(_ context.Context, manifest []byte, fieldManager string) error {
	if fieldManager != stages.FieldManager {
		return errors.New("field manager " + fieldManager)
	}
	a.applied = append(a.applied, manifest)
	return nil
}

// existingClusterStage1 is stage 1 on an existing cluster with fakes: the
// administrator's cluster, the run's own client, a rendering of four add-ons
// and a state directory.
type existingClusterFixture struct {
	stage       *stages.ExistingClusterStage1
	admin       *fake.Clientset
	run         kubernetes.Interface
	applier     *recordingApplier
	cred        *identity.Credential
	stateDir    string
	runDir      string
	ssh         *remotetest.Fake
	keyAtShares *bool
}

func newExistingClusterFixture(t *testing.T) *existingClusterFixture {
	t.Helper()
	s := newSigner(t)
	f := &existingClusterFixture{admin: adminCluster(t, s), run: fake.NewClientset(), applier: &recordingApplier{},
		stateDir: t.TempDir(), runDir: t.TempDir(), ssh: &remotetest.Fake{}}
	cfg := existingClusterConfig(t)
	seen := false
	f.keyAtShares = &seen
	f.stage = &stages.ExistingClusterStage1{
		Config: cfg,
		// The run's certificate as the deployer obtains it on an existing
		// cluster: one CSR with the administrator kubeconfig.
		Credential: func(ctx context.Context) (*identity.Credential, error) {
			return identity.ExistingClusterCertificate(ctx, identity.ExistingClusterRequest{
				Admin: f.admin, RunID: existingClusterRunID, RunDir: f.runDir, APIServer: "https://127.0.0.1:6443", ClusterCA: s.pem,
			})
		},
		Connect: func(_ context.Context, cred *identity.Credential) (kubernetes.Interface, stages.Applier, error) {
			f.cred = cred
			return f.run, f.applier, nil
		},
		Render: func(context.Context) ([]stages.RenderedAddon, error) {
			return []stages.RenderedAddon{
				{Name: "gateway-api-crds", Manifest: []byte("kind: CustomResourceDefinition\n")},
				{Name: "cilium", Manifest: []byte("kind: DaemonSet\nmetadata: {name: cilium}\n")},
				{Name: "coredns", Manifest: []byte("kind: Deployment\nmetadata: {name: coredns}\n")},
				{Name: "metrics-server", Manifest: []byte("kind: Deployment\nmetadata: {name: metrics-server}\n")},
			}, nil
		},
		Ready:    func(context.Context, kubernetes.Interface, *identity.Credential) error { return nil },
		State:    stages.NewInstallStateStore(f.stateDir, time.Now),
		StateDir: f.stateDir,
		RunID:    existingClusterRunID,
		// The hand-over notice is printed once the shares are in the
		// hand-over file; the key must not be on the cluster's volume yet.
		Terminal: writerFunc(func(p []byte) {
			if _, err := os.Stat(filepath.Join(f.stateDir, stages.ExistingClusterUnsealDir, stages.UnsealKeyFile)); err == nil {
				seen = true
			}
		}),
	}
	return f
}

type writerFunc func(p []byte)

func (w writerFunc) Write(p []byte) (int, error) { w(p); return len(p), nil }

func TestExistingClusterStage1RunsNoSSHAndNoAnsible(t *testing.T) {
	f := newExistingClusterFixture(t)
	if err := f.stage.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls := f.ssh.Calls(); len(calls) != 0 {
		t.Errorf("SSH calls: %+v", calls)
	}
	// The type has no Ansible and no SSH transport to call.
	if f.stage.Number() != 1 || f.stage.Name() != stages.Stage1Name {
		t.Errorf("stage %d %q", f.stage.Number(), f.stage.Name())
	}
}

func TestExistingClusterCredentialFromTheCSRAPI(t *testing.T) {
	f := newExistingClusterFixture(t)
	if err := f.stage.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	csrs, err := f.admin.CertificatesV1().CertificateSigningRequests().List(context.Background(), metav1.ListOptions{})
	if err != nil || len(csrs.Items) != 1 {
		t.Fatalf("CSRs %v (%v), want exactly one", csrs, err)
	}
	csr := csrs.Items[0]
	if csr.Spec.SignerName != certv1.KubeAPIServerClientSignerName || csr.Spec.ExpirationSeconds == nil || *csr.Spec.ExpirationSeconds != 3600 {
		t.Errorf("CSR signer %q expiration %v, want the API client signer and 3600 s", csr.Spec.SignerName, csr.Spec.ExpirationSeconds)
	}
	if !slices.Equal(csr.Spec.Usages, []certv1.KeyUsage{certv1.UsageClientAuth}) {
		t.Errorf("CSR usages %v", csr.Spec.Usages)
	}
	block, _ := pem.Decode(csr.Spec.Request)
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// The subject of the certificate that the first server signs on servers.
	if req.Subject.CommonName != "officina-bootloader:"+existingClusterRunID || !slices.Equal(req.Subject.Organization, []string{identity.DeployerGroup}) {
		t.Errorf("CSR subject %v", req.Subject)
	}
	// The administrator credential is used for the CSR only.
	for _, a := range f.admin.Actions() {
		if a.GetResource().Resource != "certificatesigningrequests" {
			t.Errorf("administrator credential used for %s %s", a.GetVerb(), a.GetResource().Resource)
		}
	}
	// Every later request goes through the run's certificate.
	if f.cred == nil || time.Until(f.cred.NotAfter) > time.Hour+time.Minute {
		t.Fatalf("run credential %+v", f.cred)
	}
	for _, p := range []string{f.cred.Kubeconfig, f.cred.CertFile, f.cred.KeyFile} {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0o600 || filepath.Dir(p) != f.runDir {
			t.Errorf("%s: %v %v, want mode 0600 in the run directory", p, st, err)
		}
	}
	kc, _ := os.ReadFile(f.cred.Kubeconfig)
	if bytes.Contains(kc, []byte("token")) || !bytes.Contains(kc, []byte("client-certificate")) {
		t.Errorf("run kubeconfig does not authenticate with the certificate only:\n%s", kc)
	}
}

func TestExistingClusterAppliesTheStage1Addons(t *testing.T) {
	f := newExistingClusterFixture(t)
	if err := f.stage.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, m := range f.applier.applied {
		kinds = append(kinds, strings.SplitN(string(m), "\n", 2)[0])
	}
	want := []string{"kind: CustomResourceDefinition", "kind: DaemonSet", "kind: Deployment", "kind: Deployment"}
	if len(kinds) < len(want) || !slices.Equal(kinds[:len(want)], want) {
		t.Fatalf("applied %v, want the four add-ons in order first", kinds)
	}
	// The unseal key volumes of the three nodes follow the add-ons.
	all := string(bytes.Join(f.applier.applied, []byte("\n---\n")))
	for _, n := range []string{"officina-lab0-control-plane", "officina-lab0-worker", "officina-lab0-worker2"} {
		if !strings.Contains(all, "name: openbao-unseal-"+n) {
			t.Errorf("no unseal key volume for node %s", n)
		}
	}
}

func TestExistingClusterUnsealKeyAfterTheHandover(t *testing.T) {
	f := newExistingClusterFixture(t)
	if err := f.stage.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	path, shares, err := openbao.FindUnsealShares(f.stateDir)
	if err != nil || path == "" || len(shares) == 0 {
		t.Fatalf("hand-over file %q shares %d: %v", path, len(shares), err)
	}
	if *f.keyAtShares {
		t.Error("the unseal key was on the cluster's volume before the shares were handed over")
	}
	keyFile := filepath.Join(f.stateDir, "existing-cluster", "openbao-unseal", "unseal.key")
	if stages.ExistingClusterUnsealDir != "existing-cluster/openbao-unseal" || stages.UnsealKeyFile != "unseal.key" {
		t.Errorf("paths %q %q", stages.ExistingClusterUnsealDir, stages.UnsealKeyFile)
	}
	st, err := os.Stat(keyFile)
	if err != nil || st.Mode().Perm() != 0o400 {
		t.Fatalf("unseal key %v %v, want mode 0400", st, err)
	}
	key, _ := os.ReadFile(keyFile)
	lines := make([]string, 0, len(shares))
	for _, s := range shares {
		lines = append(lines, s.String())
	}
	combined, err := openbao.CombineShares(openbao.UnsealKeySet, lines)
	if err != nil || !bytes.Equal(combined, key) {
		t.Errorf("the key file is not the key of the handed-over shares (%v)", err)
	}

	// A second run keeps the key and the shares.
	if err := f.stage.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	again, _ := os.ReadFile(keyFile)
	if !bytes.Equal(again, key) {
		t.Error("a second run replaced the unseal key")
	}
}

func TestExistingClusterMarksTheClusterCreated(t *testing.T) {
	f := newExistingClusterFixture(t)
	if _, err := f.stage.State.RecordPlan("lab0", true); err != nil {
		t.Fatal(err)
	}
	if err := f.stage.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, ok, err := f.stage.State.Load()
	if err != nil || !ok || st.ClusterCreatedAt == nil {
		t.Fatalf("install state %+v %v %v, want clusterCreatedAt", st, ok, err)
	}
}

func TestExistingClusterStage1Changes(t *testing.T) {
	f := newExistingClusterFixture(t)
	changes, err := f.stage.Changes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var resources []string
	for _, c := range changes {
		if c.Stage != stages.Stage1Name {
			t.Errorf("change %+v outside stage 1", c)
		}
		resources = append(resources, c.Resource+" "+c.Action)
	}
	for _, want := range []string{"addon/cilium " + planner.ActionCreate, "file/existing-cluster/openbao-unseal/unseal.key " + planner.ActionCreate} {
		if !slices.Contains(resources, want) {
			t.Errorf("changes %v lack %q", resources, want)
		}
	}
	// plan reads only: no CSR was created by Changes, and nothing written.
	if len(f.admin.Actions()) != 0 {
		t.Errorf("Changes used the administrator credential: %v", f.admin.Actions())
	}
	if _, err := os.Stat(filepath.Join(f.stateDir, stages.ExistingClusterUnsealDir)); err == nil {
		t.Error("Changes wrote the unseal key directory")
	}
}

func TestLabProfileWrittenOnce(t *testing.T) {
	kube := fake.NewClientset()
	ctx := context.Background()
	if err := stages.EnsureLabProfile(ctx, kube, "small", "kind"); err != nil {
		t.Fatal(err)
	}
	cm, err := kube.CoreV1().ConfigMaps(preflight.LabProfileNamespace).Get(ctx, preflight.LabProfileName, metav1.GetOptions{})
	if err != nil || cm.Data["profile"] != "small" || cm.Data["target"] != "kind" {
		t.Fatalf("lab-profile %+v %v", cm, err)
	}
	// Never overwritten: the profile is fixed at the first install.
	if err := stages.EnsureLabProfile(ctx, kube, "minimum", "servers"); err != nil {
		t.Fatal(err)
	}
	cm, _ = kube.CoreV1().ConfigMaps(preflight.LabProfileNamespace).Get(ctx, preflight.LabProfileName, metav1.GetOptions{})
	if cm.Data["profile"] != "small" || cm.Data["target"] != "kind" {
		t.Errorf("lab-profile overwritten: %v", cm.Data)
	}
	for _, a := range kube.Actions() {
		if a.GetVerb() == "update" || a.GetVerb() == "patch" {
			t.Errorf("lab-profile changed: %s", a.GetVerb())
		}
	}
}

func TestEvidenceHeaderCarriesProfileAndTarget(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "lab.yaml")
	if err := os.WriteFile(cfgPath, []byte("lab: {name: lab0}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := evidence.Build(evidence.Input{
		RunID: existingClusterRunID, LabName: "lab0", Identity: buildinfotest.Verified(t),
		GitRevision: strings.Repeat("a", 40), ConfigPath: cfgPath, Profile: "small", Target: "kind",
		StartedAt: time.Now().Add(-time.Hour), EndedAt: time.Now(),
		Operator: evidence.Operator{Username: "jdoe", OSUser: "officina", DeclaredName: "jdoe"},
		StateDir: t.TempDir(),
		Outcome:  evidence.Outcome{Result: evidence.ResultAborted, StageReached: 1, ExitCode: 4, Reason: "stage 1 failed"},
	})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := r.JSON()
	var doc struct {
		Header struct {
			Profile string `json:"profile"`
			Target  string `json:"target"`
		} `json:"header"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || doc.Header.Profile != "small" || doc.Header.Target != "kind" {
		t.Errorf("header %+v (%v)", doc.Header, err)
	}
}

func TestExistingClusterDestroy(t *testing.T) {
	stateDir := t.TempDir()
	store := stages.NewInstallStateStore(stateDir, time.Now)
	if _, err := store.RecordPlan("lab0", true); err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(stateDir, stages.ExistingClusterUnsealDir)
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, stages.UnsealKeyFile), []byte("key"), 0o400); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	exported, verified := false, false
	res := evidence.ExportResult{Root: "/export/lab0"}
	_, err := destroy.Run(context.Background(),
		destroy.Request{LabName: "lab0", ConfirmLab: "lab0", ExportTo: "/export"},
		destroy.Steps{
			UploadPending: func(context.Context) error { return nil },
			Export:        func(context.Context) (evidence.ExportResult, error) { exported = true; return res, nil },
			Verify: func(context.Context, evidence.ExportResult) (evidence.Verification, error) {
				verified = true
				return evidence.Verification{}, nil
			},
			AppendEvent:        func(context.Context, evidence.ExportResult) error { return nil },
			Reset:              stages.ExistingClusterReset(&out),
			DeleteInstallState: stages.DeleteExistingClusterState(stateDir),
		})
	if err != nil {
		t.Fatalf("destroy: %v", err)
	}
	if !exported || !verified {
		t.Errorf("export %v verify %v, want both", exported, verified)
	}
	if !strings.Contains(out.String(), "the existing cluster is not reset; delete it with lab-runner kind delete") {
		t.Errorf("output %q", out.String())
	}
	if _, err := os.Stat(filepath.Join(stateDir, stages.InstallStateFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("install-state.json kept: %v", err)
	}
	if _, err := os.Stat(keyDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("unseal key directory kept: %v", err)
	}
}
