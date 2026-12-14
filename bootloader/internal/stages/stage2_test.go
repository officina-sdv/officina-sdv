// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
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
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/preflight"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const repoLock = "../../../charts/officina-sdv/components.lock.yaml"

func labConfig() *config.Config {
	return &config.Config{
		Lab:     config.Lab{Name: "lab1", DNSZone: "lab.example"},
		Ingress: config.Ingress{Address: "192.0.2.10"},
		Servers: []config.Server{
			{Hostname: "s1", Address: "192.0.2.1", Pool: "platform", ControlPlane: true},
			{Hostname: "s2", Address: "192.0.2.2", Pool: "platform", ControlPlane: true},
			{Hostname: "s3", Address: "192.0.2.3", Pool: "platform", ControlPlane: true},
		},
	}
}

func repoLockFile(t *testing.T) *lock.Lock {
	t.Helper()
	l, err := lock.Load(repoLock)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// testCA returns a self-signed CA certificate and key in PEM.
func testCA(t *testing.T, cn string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}

// tofuPlanJSON builds `tofu show -json` output with one change per entry
// "address=action".
func tofuPlanJSON(t *testing.T, changes ...string) []byte {
	t.Helper()
	type rc struct {
		Address string `json:"address"`
		Mode    string `json:"mode"`
		Type    string `json:"type"`
		Change  struct {
			Actions []string `json:"actions"`
		} `json:"change"`
	}
	var out struct {
		Format  string `json:"format_version"`
		Changes []rc   `json:"resource_changes"`
	}
	out.Format = "1.2"
	out.Changes = []rc{}
	for _, c := range changes {
		addr, action, _ := strings.Cut(c, "=")
		r := rc{Address: addr, Mode: "managed", Type: strings.SplitN(addr, ".", 2)[0]}
		r.Change.Actions = []string{action}
		out.Changes = append(out.Changes, r)
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeTofu answers every plan with the next scripted output and records the
// variables and applies.
type fakeTofu struct {
	plans   [][]byte
	vars    []map[string]any
	applied []string
}

func (f *fakeTofu) PlanWith(_ context.Context, stage, planFile string, vars map[string]any) ([]byte, error) {
	f.vars = append(f.vars, vars)
	if len(f.plans) == 0 {
		return nil, errors.New("no plan scripted for " + stage)
	}
	p := f.plans[0]
	f.plans = f.plans[1:]
	return p, nil
}

func (f *fakeTofu) Apply(_ context.Context, stage, planFile string) error {
	f.applied = append(f.applied, stage+":"+planFile)
	return nil
}

type nopStage struct{ n int }

func (s nopStage) Number() int                                   { return s.n }
func (s nopStage) Name() string                                  { return "nop" }
func (s nopStage) Run(context.Context, *stages.RunContext) error { return nil }

func newStage2(t *testing.T, kube kubernetes.Interface, tofu *fakeTofu, cert, key []byte) *stages.Stage2 {
	t.Helper()
	return &stages.Stage2{
		Config:           labConfig(),
		Lock:             repoLockFile(t),
		Files:            stages.ModuleFiles{ChartArchives: "/charts", LocalPathManifest: "/manifests/local-path-storage.yaml"},
		Kube:             func(context.Context) (kubernetes.Interface, error) { return kube, nil },
		Tofu:             tofu,
		PlanDir:          t.TempDir(),
		ReadCA:           func() ([]byte, []byte, error) { return cert, key, nil },
		CertificateReady: func(context.Context, string, string) (bool, error) { return true, nil },
		GatewayTLS:       func(context.Context) error { return nil },
		Timeout:          time.Second,
		PollInterval:     time.Millisecond,
	}
}

func planWith(changes ...planner.InfraChange) *planner.Plan {
	return &planner.Plan{
		Infrastructure: planner.Infrastructure{Changes: changes},
		GitOps:         planner.GitOps{Changes: []planner.GitOpsChange{}},
	}
}

func TestStage2AppliesThePlannedChanges(t *testing.T) {
	kube := fake.NewClientset()
	cert, key := testCA(t, "Lab CA")
	tofu := &fakeTofu{plans: [][]byte{tofuPlanJSON(t, "helm_release.cert_manager=create", "module.gateway_namespace.kubernetes_namespace_v1.this=create")}}
	s2 := newStage2(t, kube, tofu, cert, key)
	reg, err := stages.NewRegistry(nopStage{1}, s2)
	if err != nil {
		t.Fatal(err)
	}
	p := planWith(
		planner.InfraChange{Stage: "stage2", Resource: "helm_release.cert_manager", Action: "create"},
		planner.InfraChange{Stage: "stage2", Resource: "module.gateway_namespace.kubernetes_namespace_v1.this", Action: "create"},
	)
	res, err := reg.Run(context.Background(), p)
	var nir *stages.NotInReleaseError
	if !errors.As(err, &nir) || nir.After != 2 {
		t.Fatalf("run: %v", err)
	}
	if len(res.Applied.Infrastructure) != 2 || len(tofu.applied) != 1 {
		t.Errorf("applied %v, tofu applies %v", res.Applied.Infrastructure, tofu.applied)
	}
	// Inputs: upstream helper image and lab values; nothing secret.
	v := tofu.vars[0]
	if v["dns_zone"] != "lab.example" || v["ingress_address"] != "192.0.2.10" || v["ca_secret_name"] != stages.CASecretName {
		t.Errorf("inputs %v", v)
	}
	if h, _ := v[stages.LocalPathHelperVariable].(string); !strings.HasPrefix(h, "docker.io/library/debian@sha256:") {
		t.Errorf("first helper image %q", h)
	}
	for k, val := range v {
		if strings.Contains(string(mustJSON(t, val)), "PRIVATE KEY") {
			t.Errorf("input %s holds key material", k)
		}
	}

	ctx := context.Background()
	sec, err := kube.CoreV1().Secrets(stages.CertManagerNamespace).Get(ctx, stages.CASecretName, metav1.GetOptions{})
	if err != nil || string(sec.Data[corev1.TLSCertKey]) != string(cert) || sec.Type != corev1.SecretTypeTLS {
		t.Fatalf("CA Secret: %v", err)
	}
	cm, err := kube.CoreV1().ConfigMaps(preflight.LabCANamespace).Get(ctx, preflight.LabCAName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := config.ParseCertificatePEM(cert)
	fp := preflight.Fingerprints(parsed)
	if cm.Data[preflight.LabCACertKey] != fp.Certificate || cm.Data[preflight.LabCAPublicKeyKey] != fp.PublicKey {
		t.Errorf("lab-ca %v", cm.Data)
	}
	for _, val := range cm.Data {
		if strings.Contains(val, "PRIVATE") {
			t.Error("lab-ca holds key material")
		}
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestStage2StopsBeforeAnUnplannedChange(t *testing.T) {
	kube := fake.NewClientset()
	cert, key := testCA(t, "Lab CA")
	tofu := &fakeTofu{plans: [][]byte{tofuPlanJSON(t, "helm_release.cert_manager=create", "helm_release.extra=create")}}
	s2 := newStage2(t, kube, tofu, cert, key)
	reg, _ := stages.NewRegistry(nopStage{1}, s2)
	_, err := reg.Run(context.Background(), planWith(planner.InfraChange{Stage: "stage2", Resource: "helm_release.cert_manager", Action: "create"}))
	var u *stages.UnplannedChangeError
	if !errors.As(err, &u) || u.Resource != "helm_release.extra" {
		t.Fatalf("run: %v", err)
	}
	if len(tofu.applied) != 0 {
		t.Error("applied despite an unplanned change")
	}
}

func TestStage2ZeroChangesAppliesNothing(t *testing.T) {
	kube := fake.NewClientset()
	cert, key := testCA(t, "Lab CA")
	tofu := &fakeTofu{plans: [][]byte{tofuPlanJSON(t)}}
	s2 := newStage2(t, kube, tofu, cert, key)
	reg, _ := stages.NewRegistry(nopStage{1}, s2)
	if _, err := reg.Run(context.Background(), planWith()); !errors.Is(err, stages.ErrStageNotInRelease) {
		t.Fatal(err)
	}
	if len(tofu.applied) != 0 {
		t.Errorf("applied a plan without changes: %v", tofu.applied)
	}
}

func TestStage2WaitsForTheGateway(t *testing.T) {
	kube := fake.NewClientset()
	cert, key := testCA(t, "Lab CA")
	tofu := &fakeTofu{plans: [][]byte{tofuPlanJSON(t)}}
	s2 := newStage2(t, kube, tofu, cert, key)
	calls := 0
	s2.CertificateReady = func(context.Context, string, string) (bool, error) {
		calls++
		return calls > 2, nil
	}
	tlsCalls := 0
	s2.GatewayTLS = func(context.Context) error {
		tlsCalls++
		if tlsCalls < 2 {
			return errors.New("connection refused")
		}
		return nil
	}
	reg, _ := stages.NewRegistry(nopStage{1}, s2)
	if _, err := reg.Run(context.Background(), planWith()); !errors.Is(err, stages.ErrStageNotInRelease) {
		t.Fatal(err)
	}
	if calls < 3 || tlsCalls != 2 {
		t.Errorf("certificate checks %d, TLS checks %d", calls, tlsCalls)
	}

	// A gateway that never answers fails the stage, naming the reason.
	tofu.plans = [][]byte{tofuPlanJSON(t)}
	s2.GatewayTLS = func(context.Context) error { return errors.New("connection refused") }
	s2.Timeout = 20 * time.Millisecond
	_, err := reg.Run(context.Background(), planWith())
	if err == nil || !strings.Contains(err.Error(), "does not answer TLS") {
		t.Errorf("gateway timeout: %v", err)
	}
}

func TestCASecretAndLabCAAreNeverReplaced(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewClientset()
	cert, key := testCA(t, "Lab CA")
	other, otherKey := testCA(t, "Other CA")
	if err := stages.EnsureCASecret(ctx, kube, cert, key); err != nil {
		t.Fatal(err)
	}
	if err := stages.EnsureLabCA(ctx, kube, cert); err != nil {
		t.Fatal(err)
	}
	before, _ := kube.CoreV1().ConfigMaps(preflight.LabCANamespace).Get(ctx, preflight.LabCAName, metav1.GetOptions{})

	err := stages.EnsureCASecret(ctx, kube, other, otherKey)
	if err == nil || strings.Contains(err.Error(), string(otherKey)) {
		t.Errorf("another CA: %v", err)
	}
	if err := stages.EnsureLabCA(ctx, kube, other); err != nil {
		t.Fatal(err)
	}
	after, _ := kube.CoreV1().ConfigMaps(preflight.LabCANamespace).Get(ctx, preflight.LabCAName, metav1.GetOptions{})
	if after.Data[preflight.LabCACertKey] != before.Data[preflight.LabCACertKey] {
		t.Error("lab-ca was overwritten")
	}
	// The same CA again is accepted.
	if err := stages.EnsureCASecret(ctx, kube, cert, key); err != nil {
		t.Errorf("same CA: %v", err)
	}
}

func TestStage2Reapply(t *testing.T) {
	kube := fake.NewClientset()
	cert, key := testCA(t, "Lab CA")
	tofu := &fakeTofu{plans: [][]byte{
		tofuPlanJSON(t, "kubernetes_config_map_v1.local_path=update", "kubernetes_deployment_v1.local_path=update"),
		tofuPlanJSON(t),
		tofuPlanJSON(t, "helm_release.cert_manager=update"),
	}}
	s2 := newStage2(t, kube, tofu, cert, key)
	ctx := context.Background()

	ch, err := s2.Reapply(ctx)
	if err != nil || len(ch) != 2 || len(tofu.applied) != 1 {
		t.Fatalf("re-apply: %v %v %v", ch, err, tofu.applied)
	}
	want := "harbor.lab.example/" + lock.MirrorProject + "/library/debian@sha256:"
	if h, _ := tofu.vars[0][stages.LocalPathHelperVariable].(string); !strings.HasPrefix(h, want) {
		t.Errorf("re-apply helper image %q, want %s…", h, want)
	}
	// Already set: no change, no apply.
	if ch, err := s2.Reapply(ctx); err != nil || len(ch) != 0 || len(tofu.applied) != 1 {
		t.Errorf("second re-apply: %v %v %v", ch, err, tofu.applied)
	}
	// Anything else is refused before it is applied.
	var u *stages.UnplannedChangeError
	if _, err := s2.Reapply(ctx); !errors.As(err, &u) || len(tofu.applied) != 1 {
		t.Errorf("re-apply with another change: %v", err)
	}
}

func TestCurrentHelperMirror(t *testing.T) {
	ctx := context.Background()
	cfg := labConfig()
	l := repoLockFile(t)
	if h, err := stages.CurrentHelperMirror(ctx, nil, cfg, l); h != "" || err != nil {
		t.Errorf("no cluster: %q %v", h, err)
	}
	kube := fake.NewClientset()
	if h, err := stages.CurrentHelperMirror(ctx, kube, cfg, l); h != "" || err != nil {
		t.Errorf("no ConfigMap: %q %v", h, err)
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "local-path-config", Namespace: "local-path-storage"},
		Data:       map[string]string{"helperPod.yaml": "spec:\n  containers:\n    - name: helper-pod\n      image: docker.io/library/debian@sha256:00\n"},
	}
	if _, err := kube.CoreV1().ConfigMaps("local-path-storage").Create(ctx, cm, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if h, _ := stages.CurrentHelperMirror(ctx, kube, cfg, l); h != "" {
		t.Errorf("upstream helper: %q", h)
	}
	mirrored, err := stages.MirrorImageRef(l, lock.LocalPathHelperComponent, "harbor.lab.example")
	if err != nil {
		t.Fatal(err)
	}
	cm.Data["helperPod.yaml"] = "spec:\n  containers:\n    - name: helper-pod\n      image: " + mirrored + "\n"
	if _, err := kube.CoreV1().ConfigMaps("local-path-storage").Update(ctx, cm, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if h, _ := stages.CurrentHelperMirror(ctx, kube, cfg, l); h != "harbor.lab.example" {
		t.Errorf("mirrored helper: %q", h)
	}
	// The lock moved the helper to a new digest: the mirror receives it only
	// in stage 3, so stage 2 keeps the upstream reference until then.
	cm.Data["helperPod.yaml"] = "spec:\n  containers:\n    - name: helper-pod\n      image: harbor.lab.example/officina-mirror/library/debian@sha256:" + strings.Repeat("0", 64) + "\n"
	if _, err := kube.CoreV1().ConfigMaps("local-path-storage").Update(ctx, cm, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if h, _ := stages.CurrentHelperMirror(ctx, kube, cfg, l); h != "" {
		t.Errorf("mirrored helper at the previous digest: %q, want upstream", h)
	}
}

func TestStage2InputsMatchTheModule(t *testing.T) {
	v, err := stages.Stage2Inputs(labConfig(), repoLockFile(t), stages.ModuleFiles{ChartArchives: "/c", LocalPathManifest: "/m"}, "")
	if err != nil {
		t.Fatal(err)
	}
	images, _ := v["images"].(map[string]any)
	for _, name := range []string{"local-path-provisioner", "cert-manager-controller", "cert-manager-webhook"} {
		img, _ := images[name].(map[string]any)
		if d, _ := img["digest"].(string); !strings.HasPrefix(d, "sha256:") {
			t.Errorf("image %s: %v", name, img)
		}
	}
	if d, _ := v["local_path_manifest_sha256"].(string); !strings.HasPrefix(d, "sha256:") {
		t.Errorf("manifest digest %q", d)
	}
	if a, _ := v["server_addresses"].([]string); len(a) != 3 {
		t.Errorf("server addresses %v", a)
	}
}
