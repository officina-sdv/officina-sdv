// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/preflight"
)

// Stage2Name is the name of the second stage: cluster infrastructure.
const Stage2Name = "stage2"

// Objects of stage 2 that the deployer writes or reads itself.
const (
	CertManagerNamespace = "cert-manager"
	// CASecretName holds the lab CA for the ClusterIssuer; created through
	// the Kubernetes API, never through OpenTofu.
	CASecretName        = "officina-lab-ca" //nolint:gosec // a Secret name, not a credential
	WildcardCertificate = "wildcard"
	localPathNamespace  = "local-path-storage"
	localPathConfigMap  = "local-path-config"
	localPathManifest   = "local-path-provisioner-manifest"
)

// Waits of stage 2.
const (
	defaultStage2Timeout = 15 * time.Minute
	stage2PollInterval   = 5 * time.Second
)

// stage2Images are the locked images stage 2 installs. They are bootstrap
// exceptions and stay on their upstream references.
var stage2Images = []string{
	"local-path-provisioner",
	"cert-manager-controller", "cert-manager-webhook", "cert-manager-cainjector",
	"cert-manager-acmesolver", "cert-manager-startupapicheck",
}

// reapplyResources are the only resources the stage-2 re-apply of stage 3 may
// change: the helper-pod ConfigMap and the provisioner it rolls.
var reapplyResources = map[string]bool{
	"kubernetes_config_map_v1.local_path": true,
	"kubernetes_deployment_v1.local_path": true,
}

// ModuleFiles are the files in the deployer image that the OpenTofu modules
// read, already verified against the component lock by the image build.
type ModuleFiles struct {
	// ChartArchives holds <chart>/chart.tgz for every chart a module installs.
	ChartArchives string
	// LocalPathManifest is the locked local-path-provisioner manifest.
	LocalPathManifest string
	// PostRender is the deployer binary, the Helm post-renderer that adds
	// the inventory labels.
	PostRender string
}

// LockedImages returns the repository, digest and version tag of each named
// image of the lock, upstream or in the mirror of mirrorHost, as an OpenTofu
// map value. Charts that build "<repository>:<tag>" get "<tag>@<digest>".
func LockedImages(l *lock.Lock, mirrorHost string, names []string) (map[string]any, error) {
	out := map[string]any{}
	for _, n := range names {
		c, repo, err := lockedImage(l, n, mirrorHost)
		if err != nil {
			return nil, err
		}
		out[n] = map[string]any{"repository": repo, "digest": c.Digest, "tag": c.Version}
	}
	return out, nil
}

// ServerAddresses returns the addresses of the lab servers.
func ServerAddresses(cfg *config.Config) []string {
	out := make([]string, 0, len(cfg.Servers))
	for _, s := range cfg.Servers {
		out = append(out, s.Address)
	}
	return out
}

// Stage2Inputs returns the input variables of the stage-2 module. mirrorHost
// is empty until stage 3 has signed the helper image, then harbor.<zone>.
func Stage2Inputs(cfg *config.Config, l *lock.Lock, files ModuleFiles, mirrorHost string) (map[string]any, error) {
	images, err := LockedImages(l, "", stage2Images)
	if err != nil {
		return nil, err
	}
	helper, err := Stage2Variables(l, mirrorHost)
	if err != nil {
		return nil, err
	}
	m, ok := l.Component(localPathManifest)
	if !ok || m.Digest == "" {
		return nil, fmt.Errorf("lock entry %s missing or without digest", localPathManifest)
	}
	return map[string]any{
		"dns_zone":                   cfg.Lab.DNSZone,
		"ingress_address":            cfg.Ingress.Address,
		"server_addresses":           ServerAddresses(cfg),
		"images":                     images,
		"chart_archives":             files.ChartArchives,
		"postrender_binary":          files.PostRender,
		"local_path_manifest":        files.LocalPathManifest,
		"local_path_manifest_sha256": m.Digest,
		LocalPathHelperVariable:      helper[LocalPathHelperVariable],
		"ca_secret_name":             CASecretName,
		"conformance_enabled":        cfg.Conformance.Enabled,
	}, nil
}

// MirrorHost returns the lab registry host, harbor.<zone>.
func MirrorHost(cfg *config.Config) string { return "harbor." + cfg.Lab.DNSZone }

// CurrentHelperMirror returns harbor.<zone> when the local-path helper-pod
// ConfigMap already names the locked helper image in the lab mirror (stage 3
// has re-applied stage 2), and "" before that, without a cluster, or when the
// lock moved the helper to a digest the mirror receives only in stage 3, so
// that a plan of an installed lab keeps the signed reference and a bumped
// helper stays upstream until it is mirrored.
func CurrentHelperMirror(ctx context.Context, kube kubernetes.Interface, cfg *config.Config, l *lock.Lock) (string, error) {
	if kube == nil {
		return "", nil
	}
	cm, err := kube.CoreV1().ConfigMaps(localPathNamespace).Get(ctx, localPathConfigMap, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read the local-path helper configuration: %w", err)
	}
	var pod struct {
		Spec struct {
			Containers []struct {
				Image string `json:"image"`
			} `json:"containers"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal([]byte(cm.Data["helperPod.yaml"]), &pod); err != nil {
		return "", fmt.Errorf("local-path helper pod: %w", err)
	}
	host := MirrorHost(cfg)
	locked, err := MirrorImageRef(l, lock.LocalPathHelperComponent, host)
	if err != nil {
		return "", err
	}
	for _, c := range pod.Spec.Containers {
		if c.Image == locked {
			return host, nil
		}
	}
	return "", nil
}

// TofuModule plans and applies an OpenTofu stage module.
type TofuModule interface {
	PlanWith(ctx context.Context, stage, planFile string, vars map[string]any) ([]byte, error)
	Apply(ctx context.Context, stage, planFile string) error
}

// tofuInfraChanges returns the infrastructure changes of a stage's plan.
func tofuInfraChanges(stage string, out []byte) ([]planner.InfraChange, error) {
	p, err := planner.Build(planner.Header{}, planner.Environment{}, &planner.Sources{Tofu: map[string][]byte{stage: out}})
	if err != nil {
		return nil, err
	}
	return p.Infrastructure.Changes, nil
}

// Stage2 installs the cluster infrastructure with OpenTofu: local-path
// storage, cert-manager, the lab CA issuer and the shared gateway.
type Stage2 struct {
	Config *config.Config
	Lock   *lock.Lock
	Files  ModuleFiles
	Kube   func(ctx context.Context) (kubernetes.Interface, error)
	Tofu   TofuModule
	// PlanDir receives the apply-time plan files (the run's directory).
	PlanDir string
	// ReadCA returns the configured CA certificate and key (PEM).
	ReadCA func() (cert, key []byte, err error)
	// CertificateReady reports whether a cert-manager Certificate is Ready.
	CertificateReady func(ctx context.Context, namespace, name string) (bool, error)
	// GatewayTLS checks that the gateway answers TLS with the lab CA.
	GatewayTLS   func(ctx context.Context) error
	Timeout      time.Duration
	PollInterval time.Duration
	Log          *slog.Logger
}

// Number implements Stage.
func (s *Stage2) Number() int { return 2 }

// Name implements Stage.
func (s *Stage2) Name() string { return Stage2Name }

func (s *Stage2) log() *slog.Logger {
	if s.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.Log
}

// Run implements Stage: every change of the apply-time plan must be in the
// run's plan; then the plan is applied, the CA Secret and the lab-ca
// ConfigMap are written through the Kubernetes API, and the stage waits for
// the wildcard certificate and the gateway.
func (s *Stage2) Run(ctx context.Context, rc *RunContext) error {
	kube, err := s.Kube(ctx)
	if err != nil {
		return fmt.Errorf("stage 2 needs the cluster: %w", err)
	}
	mirror, err := CurrentHelperMirror(ctx, kube, s.Config, s.Lock)
	if err != nil {
		return err
	}
	vars, err := Stage2Inputs(s.Config, s.Lock, s.Files, mirror)
	if err != nil {
		return err
	}
	planFile := filepath.Join(s.PlanDir, "tofu-stage2-apply.plan")
	out, err := s.Tofu.PlanWith(ctx, Stage2Name, planFile, vars)
	if err != nil {
		return err
	}
	changes, err := tofuInfraChanges(Stage2Name, out)
	if err != nil {
		return err
	}
	if err := admitInfra(rc, changes); err != nil {
		return err
	}
	if len(changes) > 0 {
		err := s.Tofu.Apply(ctx, Stage2Name, planFile)
		recordInfra(rc, changes, err)
		if err != nil {
			return err
		}
	}
	cert, key, err := s.ReadCA()
	if err != nil {
		return err
	}
	if err := EnsureCASecret(ctx, kube, cert, key); err != nil {
		return err
	}
	if err := EnsureLabCA(ctx, kube, cert); err != nil {
		return err
	}
	if err := EnsureLabConformance(ctx, kube, s.Config.Conformance.Enabled); err != nil {
		return err
	}
	if err := EnsureLabProfile(ctx, kube, s.Config.Profile, s.Config.Target()); err != nil {
		return err
	}
	return s.waitGateway(ctx)
}

// EnsureLabProfile writes ConfigMap officina-gateway/lab-profile with the
// profile and the target of the first install; an existing ConfigMap is
// never overwritten, because the profile is fixed at the first install
// (plan refuses a change).
func EnsureLabProfile(ctx context.Context, kube kubernetes.Interface, profile, target string) error {
	cms := kube.CoreV1().ConfigMaps(preflight.LabProfileNamespace)
	_, err := cms.Get(ctx, preflight.LabProfileName, metav1.GetOptions{})
	if err == nil {
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return fmt.Errorf("read ConfigMap %s/%s: %w", preflight.LabProfileNamespace, preflight.LabProfileName, err)
	}
	_, err = cms.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name: preflight.LabProfileName, Namespace: preflight.LabProfileNamespace,
			Labels: map[string]string{"officina-sdv.github.io/installed-by": FieldManager},
		},
		Data: map[string]string{preflight.LabProfileKey: profile, preflight.LabTargetKey: target},
	}, metav1.CreateOptions{FieldManager: FieldManager})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create ConfigMap %s/%s: %w", preflight.LabProfileNamespace, preflight.LabProfileName, err)
	}
	return nil
}

// waitGateway waits until the wildcard certificate is Ready and the gateway
// answers TLS.
func (s *Stage2) waitGateway(ctx context.Context) error {
	timeout, interval := s.Timeout, s.PollInterval
	if timeout == 0 {
		timeout = defaultStage2Timeout
	}
	if interval == 0 {
		interval = stage2PollInterval
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last string
	for {
		ready, err := s.CertificateReady(ctx, preflight.LabCANamespace, WildcardCertificate)
		switch {
		case err != nil:
			last = err.Error()
		case !ready:
			last = "the wildcard certificate is not Ready"
		default:
			if err := s.GatewayTLS(ctx); err != nil {
				last = "the gateway does not answer TLS: " + err.Error()
			} else {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("stage 2: %s", last)
		case <-time.After(interval):
		}
	}
}

// Reapply re-applies stage 2 with the local-path helper image set to its
// signed mirror reference. It refuses a plan that would change anything else,
// and returns the changes it applied (none when the reference is already set).
func (s *Stage2) Reapply(ctx context.Context) ([]planner.InfraChange, error) {
	vars, err := Stage2Inputs(s.Config, s.Lock, s.Files, MirrorHost(s.Config))
	if err != nil {
		return nil, err
	}
	planFile := filepath.Join(s.PlanDir, "tofu-stage2-reapply.plan")
	out, err := s.Tofu.PlanWith(ctx, Stage2Name, planFile, vars)
	if err != nil {
		return nil, err
	}
	changes, err := tofuInfraChanges(Stage2Name, out)
	if err != nil {
		return nil, err
	}
	for _, c := range changes {
		if !reapplyResources[c.Resource] || c.Action != planner.ActionUpdate {
			return nil, &UnplannedChangeError{Change: Change{Layer: LayerInfrastructure, Stage: c.Stage, Resource: c.Resource, Action: c.Action}}
		}
	}
	if len(changes) == 0 {
		return nil, nil
	}
	s.log().Info("re-applying stage 2 with the signed helper image", "changes", len(changes))
	return changes, s.Tofu.Apply(ctx, Stage2Name, planFile)
}

// EnsureCASecret creates the lab CA Secret of the ClusterIssuer in
// cert-manager when it is missing. An existing Secret must hold the same
// certificate: a different CA is refused, never replaced. The key is never
// logged or returned in an error.
func EnsureCASecret(ctx context.Context, kube kubernetes.Interface, cert, key []byte) error {
	secrets := kube.CoreV1().Secrets(CertManagerNamespace)
	cur, err := secrets.Get(ctx, CASecretName, metav1.GetOptions{})
	if err == nil {
		if !bytes.Equal(bytes.TrimSpace(cur.Data[corev1.TLSCertKey]), bytes.TrimSpace(cert)) {
			return fmt.Errorf("the Secret %s/%s holds another certificate authority; changing the CA of an installed lab is not supported", CertManagerNamespace, CASecretName)
		}
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return fmt.Errorf("read Secret %s/%s: %w", CertManagerNamespace, CASecretName, err)
	}
	_, err = secrets.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: CASecretName, Namespace: CertManagerNamespace,
			Labels: map[string]string{"officina-sdv.github.io/installed-by": FieldManager},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{corev1.TLSCertKey: cert, corev1.TLSPrivateKeyKey: key},
	}, metav1.CreateOptions{FieldManager: FieldManager})
	if err != nil {
		return fmt.Errorf("create Secret %s/%s: %w", CertManagerNamespace, CASecretName, err)
	}
	return nil
}

// EnsureLabCA writes ConfigMap officina-gateway/lab-ca with the SHA-256 of
// the CA certificate and of its public key, on the first install only: an
// existing ConfigMap is never overwritten (plan compares against it).
func EnsureLabCA(ctx context.Context, kube kubernetes.Interface, certPEM []byte) error {
	cms := kube.CoreV1().ConfigMaps(preflight.LabCANamespace)
	_, err := cms.Get(ctx, preflight.LabCAName, metav1.GetOptions{})
	if err == nil {
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return fmt.Errorf("read ConfigMap %s/%s: %w", preflight.LabCANamespace, preflight.LabCAName, err)
	}
	cert, err := config.ParseCertificatePEM(certPEM)
	if err != nil {
		return fmt.Errorf("CA certificate: %w", err)
	}
	fp := preflight.Fingerprints(cert)
	_, err = cms.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name: preflight.LabCAName, Namespace: preflight.LabCANamespace,
			Labels: map[string]string{"officina-sdv.github.io/installed-by": FieldManager},
		},
		Data: map[string]string{preflight.LabCACertKey: fp.Certificate, preflight.LabCAPublicKeyKey: fp.PublicKey},
	}, metav1.CreateOptions{FieldManager: FieldManager})
	if apierrors.IsAlreadyExists(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("create ConfigMap %s/%s: %w", preflight.LabCANamespace, preflight.LabCAName, err)
	}
	return nil
}

// EnsureLabConformance writes ConfigMap officina-gateway/lab-conformance with
// conformance.enabled of the first install; an existing ConfigMap is never
// overwritten, because the switch is fixed at the first install (plan
// refuses a change).
func EnsureLabConformance(ctx context.Context, kube kubernetes.Interface, enabled bool) error {
	cms := kube.CoreV1().ConfigMaps(preflight.LabConformanceNamespace)
	_, err := cms.Get(ctx, preflight.LabConformanceName, metav1.GetOptions{})
	if err == nil {
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return fmt.Errorf("read ConfigMap %s/%s: %w", preflight.LabConformanceNamespace, preflight.LabConformanceName, err)
	}
	_, err = cms.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name: preflight.LabConformanceName, Namespace: preflight.LabConformanceNamespace,
			Labels: map[string]string{"officina-sdv.github.io/installed-by": FieldManager},
		},
		Data: map[string]string{preflight.LabConformanceKey: strconv.FormatBool(enabled)},
	}, metav1.CreateOptions{FieldManager: FieldManager})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create ConfigMap %s/%s: %w", preflight.LabConformanceNamespace, preflight.LabConformanceName, err)
	}
	return nil
}

var certificateResource = schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}

// CertificateReadiness returns a CertificateReady function that reads
// cert-manager Certificates through the dynamic client.
func CertificateReadiness(dyn dynamic.Interface) func(ctx context.Context, namespace, name string) (bool, error) {
	return func(ctx context.Context, namespace, name string) (bool, error) {
		u, err := dyn.Resource(certificateResource).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
		for _, c := range conds {
			m, ok := c.(map[string]any)
			if ok && m["type"] == "Ready" && m["status"] == "True" {
				return true, nil
			}
		}
		return false, nil
	}
}

// GatewayTLSCheck returns a check that completes a TLS handshake (1.2 or
// later) with the gateway on the ingress address for a name under the zone,
// and verifies the served certificate against the lab CA only.
func GatewayTLSCheck(cfg *config.Config, caPEM []byte) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return errors.New("the CA certificate is not PEM")
		}
		d := tls.Dialer{Config: &tls.Config{
			RootCAs:    pool,
			ServerName: "gateway." + cfg.Lab.DNSZone,
			MinVersion: tls.VersionTLS12,
		}}
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(cfg.Ingress.Address, "443"))
		if err != nil {
			return err
		}
		return conn.Close()
	}
}
