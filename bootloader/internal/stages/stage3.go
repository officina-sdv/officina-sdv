// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/internal/cephreadiness"
)

// Stage3Name is the name of the third stage: foundation services.
const Stage3Name = "stage3"

// HarborDatabasePasswordEnv passes the password of Harbor's internal database
// to OpenTofu as an ephemeral variable, never stored in the plan or the state.
const HarborDatabasePasswordEnv = "TF_VAR_harbor_database_password" //nolint:gosec // the name of a variable, not a credential

// Stage-3 images that stay on their upstream references: OpenBao and Harbor
// run before the mirror exists (bootstrap exceptions).
var stage3BootstrapImages = []string{
	"openbao-image",
	"harbor-core", "harbor-jobservice", "harbor-portal", "harbor-registry",
	"harbor-registryctl", "harbor-db", "harbor-valkey", "harbor-trivy-adapter",
}

// Stage-3 images from their signed mirror references. fluent-bit-image (the
// OpenBao audit sidecar) starts upstream and is re-pointed once signed.
var stage3MirrorImages = []string{"external-secrets-image", "argocd-image", "argocd-redis"}

// sweeperImage is in the lock once the image is released.
const sweeperImage = "officina-sweeper"

// handshakeImage is the lock entry of the released officina-handshake image.
const handshakeImage = "officina-handshake"

// The phases of the stage-3 module, as OpenTofu targets.
var (
	// Stage3SystemTargets is officina-system, applied first.
	Stage3SystemTargets = []string{
		"module.officina_system", "kubernetes_service_account_v1.officina_bootloader",
		"kubernetes_role_v1.system", "kubernetes_role_binding_v1.system",
	}
	// Stage3NamespaceTargets are the namespaces the deployer writes Secrets
	// into before their tools are installed.
	Stage3NamespaceTargets = []string{"module.openbao_namespace", "module.harbor_namespace", "module.argocd_namespace"}
	// Stage3BootstrapTargets are OpenBao and Harbor (bootstrap exceptions).
	Stage3BootstrapTargets = []string{
		"helm_release.openbao", "helm_release.openbao_route",
		"kubernetes_role_v1.openbao_proxy", "kubernetes_role_binding_v1.openbao_proxy",
		"kubernetes_role_v1.openbao_exec", "kubernetes_role_binding_v1.openbao_exec",
		"helm_release.harbor", "helm_release.harbor_route",
	}
)

// Stage3Files are the files in the deployer image that the stage-3 module
// reads.
type Stage3Files struct {
	ModuleFiles
	// PlatformCharts is the repository's charts/ directory in the image.
	PlatformCharts string
}

// Stage3Options are the lab-dependent inputs of stage 3 besides the
// configuration and the lock.
type Stage3Options struct {
	// Signed reports that every locked image is mirrored and signed: the
	// audit sidecar uses its mirror reference, and the GitOps releases are
	// installed.
	Signed bool
	// SigningPublicKey is the platform signing public key (PEM), "" before
	// the secret store exists.
	SigningPublicKey string
	// GitHostCIDRs are the addresses of the Git host.
	GitHostCIDRs []string
	// LabCACertificate is the lab CA certificate (PEM), which Argo CD
	// trusts for the identity provider's issuer.
	LabCACertificate string
	// Profile is the lab's effective profile; its component values go to
	// the module releases and to the root application. Nil passes none.
	Profile *config.Profile
}

// stage3Releases are the module releases that take a profile's component
// values directly; every other component is a platform chart of the root
// application.
var stage3Releases = []string{"openbao", "harbor", "argocd"}

// ComponentValues splits a profile's component values into the YAML
// overlay of each stage-3 release and, under officina-sdv, the components
// the root application passes to its platform charts.
func ComponentValues(p *config.Profile) (map[string]string, error) {
	out := map[string]string{}
	if p == nil {
		return out, nil
	}
	charts := map[string]any{}
	for name, v := range p.Components {
		if !slices.Contains(stage3Releases, name) {
			charts[name] = v
			continue
		}
		data, err := yaml.Marshal(v)
		if err != nil {
			return nil, err
		}
		out[name] = string(data)
	}
	if len(charts) > 0 {
		data, err := yaml.Marshal(charts)
		if err != nil {
			return nil, err
		}
		out["officina-sdv"] = string(data)
	}
	return out, nil
}

// Stage3Inputs returns the input variables of the stage-3 module.
func Stage3Inputs(cfg *config.Config, l *lock.Lock, files Stage3Files, o Stage3Options) (map[string]any, error) {
	images, err := LockedImages(l, "", stage3BootstrapImages)
	if err != nil {
		return nil, err
	}
	mirrorHost := MirrorHost(cfg)
	mirrored := append([]string{}, stage3MirrorImages...)
	if _, ok := l.Component(sweeperImage); ok {
		mirrored = append(mirrored, sweeperImage)
	}
	mi, err := LockedImages(l, mirrorHost, mirrored)
	if err != nil {
		return nil, err
	}
	for k, v := range mi {
		images[k] = v
	}
	sidecarHost := ""
	if o.Signed {
		sidecarHost = mirrorHost
	}
	si, err := LockedImages(l, sidecarHost, []string{"fluent-bit-image"})
	if err != nil {
		return nil, err
	}
	images["fluent-bit-image"] = si["fluent-bit-image"]
	// The handshake image, from its lock entry only: its digest and the
	// repository path it is mirrored to, so that every consumer names the
	// mirrored image. Both are empty until the image is released and pinned.
	handshakeDigest, handshakePath := "", ""
	if c, ok := l.Component(handshakeImage); ok {
		p, err := lock.MirrorPath(c.Source)
		if err != nil {
			return nil, fmt.Errorf("lock entry %s: %w", handshakeImage, err)
		}
		handshakeDigest, handshakePath = c.Digest, p
	}
	cidrs := o.GitHostCIDRs
	if cidrs == nil {
		cidrs = []string{}
	}
	components, err := ComponentValues(o.Profile)
	if err != nil {
		return nil, err
	}
	// On an existing cluster each node's OSD runs on its loop device.
	cephDevices := []map[string]string{}
	if ec := cfg.ExistingCluster; ec != nil {
		for _, d := range ec.CephDevices {
			cephDevices = append(cephDevices, map[string]string{"node": d.Node, "device": d.Device})
		}
	}
	readiness := map[string]any{"enabled": false, "producerImage": "", "config": "", "metadata": map[string]string{}}
	if cfg.PoC.CephAuthWarningReadiness.Enabled {
		observer, err := CephObserverConfig(cfg, l)
		if err != nil {
			return nil, err
		}
		producer, producerRepo, err := lockedImage(l, handshakeImage, mirrorHost)
		if err != nil {
			return nil, err
		}
		metadata, err := cephreadiness.DesiredMetadata(observer)
		if err != nil {
			return nil, err
		}
		encoded, err := json.Marshal(observer)
		if err != nil {
			return nil, err
		}
		readiness = map[string]any{"enabled": true, "producerImage": producerRepo + "@" + producer.Digest, "config": string(encoded), "metadata": metadata}
	}
	return map[string]any{
		"ceph_readiness":      readiness,
		"ceph_devices":        cephDevices,
		"profile":             cfg.Profile,
		"component_values":    components,
		"dns_zone":            cfg.Lab.DNSZone,
		"server_addresses":    ServerAddresses(cfg),
		"images":              images,
		"chart_archives":      files.ChartArchives,
		"platform_charts":     files.PlatformCharts,
		"postrender_binary":   files.PostRender,
		"git_url":             cfg.Git.URL,
		"git_revision":        cfg.Git.Revision,
		"git_host_cidrs":      cidrs,
		"signing_public_key":  o.SigningPublicKey,
		"conformance_enabled": cfg.Conformance.Enabled,
		"install_gitops":      o.Signed,
		"lab_ca_certificate":  o.LabCACertificate,
		// The handshake jobs of the GitOps waves need the released image.
		"handshake_image_digest": handshakeDigest,
		"handshake_image_path":   handshakePath,
		// Lab values the root application passes to the wave charts.
		"ingress_address":         cfg.Ingress.Address,
		"evidence_retention_days": cfg.Evidence.RetentionDays,
		"secrets_max_age_days":    cfg.Secrets.MaxAgeDays,
		"administrator":           map[string]any{"email": cfg.Administrator.Email, "name": cfg.Administrator.Name},
	}, nil
}

// GitHostCIDRs resolves the host of the Git URL to /32 and /128 CIDRs.
func GitHostCIDRs(ctx context.Context, gitURL string, resolve func(ctx context.Context, host string) ([]net.IPAddr, error)) ([]string, error) {
	u, err := url.Parse(gitURL)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("git.url %q has no host", gitURL)
	}
	if resolve == nil {
		resolve = net.DefaultResolver.LookupIPAddr
	}
	addrs, err := resolve(ctx, u.Hostname())
	if err != nil {
		return nil, fmt.Errorf("resolve the Git host %s: %w", u.Hostname(), err)
	}
	var out []string
	for _, a := range addrs {
		if v4 := a.IP.To4(); v4 != nil {
			out = append(out, v4.String()+"/32")
		} else {
			out = append(out, a.IP.String()+"/128")
		}
	}
	sort.Strings(out)
	return out, nil
}

// TargetedTofu plans parts of a stage module and applies the plans, with
// extra environment for ephemeral variables.
type TargetedTofu interface {
	PlanTargets(ctx context.Context, stage, planFile string, vars map[string]any, targets, env []string) ([]byte, error)
	ApplyEnv(ctx context.Context, stage, planFile string, env []string) error
}

// Stage3Steps are the steps of stage 3 outside OpenTofu, in the order they
// run. Each returns an error that carries its exit status (8 for mirroring,
// scan-gate and signing failures).
type Stage3Steps struct {
	// GenerateSecrets creates Harbor's internal Secrets and Argo CD's server
	// key in harbor and argocd through the Kubernetes API.
	GenerateSecrets func(ctx context.Context, kube kubernetes.Interface) error
	// SecretEnv returns the environment of ephemeral OpenTofu variables read
	// from those Secrets (Harbor's database password).
	SecretEnv func(ctx context.Context, kube kubernetes.Interface) ([]string, error)
	// AdmissionFirst brings the admission policies of an installed lab to
	// the run's revision before the secret store's release is touched;
	// admit admits the move of the root Application through the run's plan.
	AdmissionFirst func(ctx context.Context, admit func() error) error
	// ConfigureOpenBao initialises (first install), hands over and
	// configures OpenBao, writes the managed secrets, and returns the
	// signing public key.
	ConfigureOpenBao func(ctx context.Context, kube kubernetes.Interface) (publicKeyPEM string, err error)
	// ConfigureHarbor creates the projects, the scan-all schedule, the CVE
	// allowlist and the pull prevention.
	ConfigureHarbor func(ctx context.Context) error
	// Promote mirrors, scans, gates and signs every locked image.
	Promote func(ctx context.Context) error
	// Repoint pre-pulls and re-points the cluster add-ons to their signed
	// mirror references.
	Repoint func(ctx context.Context) error
	// ReapplyStage2 re-applies stage 2 with the signed local-path helper.
	ReapplyStage2 func(ctx context.Context) ([]planner.InfraChange, error)
	// WaitHealthy waits until every stage-3 release is healthy.
	WaitHealthy func(ctx context.Context, kube kubernetes.Interface) error
}

// Stage3 installs the foundation services: officina-system, OpenBao and
// Harbor (on an installed lab after the admission policies of the run's
// revision), the mirror of every locked image, the re-point of the add-ons and
// of the local-path helper to signed mirror references, External Secrets,
// Argo CD, officina-sweeper and the root Application.
type Stage3 struct {
	Config  *config.Config
	Lock    *lock.Lock
	Files   Stage3Files
	Options Stage3Options
	Kube    func(ctx context.Context) (kubernetes.Interface, error)
	Tofu    TargetedTofu
	PlanDir string
	Steps   Stage3Steps
	// OnSigningKey receives the signing public key as soon as it exists
	// (the run's evidence record header).
	OnSigningKey func(publicKeyPEM string)
	Log          *slog.Logger
}

// Number implements Stage.
func (s *Stage3) Number() int { return 3 }

// Name implements Stage.
func (s *Stage3) Name() string { return Stage3Name }

func (s *Stage3) log() *slog.Logger {
	if s.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.Log
}

// phase plans the targets with the given options, admits every change
// through the run's plan, and applies. An update of a resource that an
// earlier phase of this run created is the rest of that planned creation
// (the signed mirror reference of an image that was upstream until signed)
// and needs no second entry in the plan.
func (s *Stage3) phase(ctx context.Context, rc *RunContext, applied map[string]bool, name string, o Stage3Options, targets, env []string) error {
	vars, err := Stage3Inputs(s.Config, s.Lock, s.Files, o)
	if err != nil {
		return err
	}
	planFile := filepath.Join(s.PlanDir, "tofu-stage3-"+name+".plan")
	out, err := s.Tofu.PlanTargets(ctx, Stage3Name, planFile, vars, targets, env)
	if err != nil {
		return err
	}
	changes, err := tofuInfraChanges(Stage3Name, out)
	if err != nil {
		return err
	}
	var planned []planner.InfraChange
	for _, c := range changes {
		if c.Action == planner.ActionUpdate && applied[c.Resource] {
			continue
		}
		planned = append(planned, c)
	}
	if err := admitInfra(rc, planned); err != nil {
		return err
	}
	if len(changes) == 0 {
		return nil
	}
	for _, c := range changes {
		applied[c.Resource] = true
	}
	s.log().Info("applying stage 3", "phase", name, "changes", len(changes))
	err = s.Tofu.ApplyEnv(ctx, Stage3Name, planFile, env)
	recordInfra(rc, planned, err)
	return err
}

// Run implements Stage.
func (s *Stage3) Run(ctx context.Context, rc *RunContext) error {
	if err := s.Steps.validate(); err != nil {
		return err
	}
	kube, err := s.Kube(ctx)
	if err != nil {
		return fmt.Errorf("stage 3 needs the cluster: %w", err)
	}
	// Before the mirror is signed (first install) the audit sidecar starts
	// upstream; on an installed lab it keeps its signed reference.
	bootstrap := s.Options
	applied := map[string]bool{}
	if err := s.phase(ctx, rc, applied, "system", bootstrap, Stage3SystemTargets, nil); err != nil {
		return err
	}
	if err := s.phase(ctx, rc, applied, "namespaces", bootstrap, Stage3NamespaceTargets, nil); err != nil {
		return err
	}
	if err := s.Steps.GenerateSecrets(ctx, kube); err != nil {
		return err
	}
	env, err := s.Steps.SecretEnv(ctx, kube)
	if err != nil {
		return err
	}
	// On an installed lab the admission policies come from Git and judge the
	// releases below; the policies of this revision go first.
	if err := s.Steps.AdmissionFirst(ctx, func() error {
		return rc.Admit(Change{Layer: LayerInfrastructure, Stage: Stage3Name, Resource: RootApplicationRelease, Action: planner.ActionUpdate})
	}); err != nil {
		return err
	}
	if err := s.phase(ctx, rc, applied, "bootstrap", bootstrap, Stage3BootstrapTargets, env); err != nil {
		return err
	}
	pub, err := s.Steps.ConfigureOpenBao(ctx, kube)
	if err != nil {
		return err
	}
	if s.OnSigningKey != nil && pub != "" {
		s.OnSigningKey(pub)
	}
	if err := s.Steps.ConfigureHarbor(ctx); err != nil {
		return err
	}
	if err := s.Steps.Promote(ctx); err != nil {
		return err
	}
	if err := s.Steps.Repoint(ctx); err != nil {
		return err
	}
	if _, err := s.Steps.ReapplyStage2(ctx); err != nil {
		return err
	}
	final := s.Options
	final.Signed = true
	if pub != "" {
		final.SigningPublicKey = pub
	}
	if err := s.phase(ctx, rc, applied, "foundation", final, nil, env); err != nil {
		return err
	}
	return s.Steps.WaitHealthy(ctx, kube)
}

func (st Stage3Steps) validate() error {
	var missing []string
	for name, f := range map[string]bool{
		"GenerateSecrets": st.GenerateSecrets == nil, "SecretEnv": st.SecretEnv == nil,
		"AdmissionFirst":   st.AdmissionFirst == nil,
		"ConfigureOpenBao": st.ConfigureOpenBao == nil, "ConfigureHarbor": st.ConfigureHarbor == nil,
		"Promote": st.Promote == nil, "Repoint": st.Repoint == nil,
		"ReapplyStage2": st.ReapplyStage2 == nil, "WaitHealthy": st.WaitHealthy == nil,
	} {
		if f {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return errors.New("stage 3 is missing steps: " + strings.Join(missing, ", "))
	}
	return nil
}

// HarborDatabaseEnv returns the ephemeral OpenTofu variable with the password
// of Harbor's internal database, read from the deployer's Secret.
func HarborDatabaseEnv(ctx context.Context, kube kubernetes.Interface) ([]string, error) {
	v, err := GeneratedValues(ctx, kube)
	if err != nil {
		return nil, err
	}
	return []string{HarborDatabasePasswordEnv + "=" + v["harbor-internal"]["databasePassword"]}, nil
}

// CephObserverConfig derives the shared consumer identity from desired inputs.
// It never learns expectations from the observed cluster.
func CephObserverConfig(cfg *config.Config, l *lock.Lock) (cephreadiness.ObserverConfig, error) {
	var zero cephreadiness.ObserverConfig
	if !cfg.PoC.CephAuthWarningReadiness.Enabled || cfg.Profile != "small" || !cfg.Conformance.Enabled || cfg.ExistingCluster == nil || len(cfg.ExistingCluster.CephDevices) < 3 || len(cfg.ExistingCluster.CephDevices) > 16 {
		return zero, errors.New("readiness requires isolated small existing-cluster configuration")
	}
	producer, _, err := lockedImage(l, handshakeImage, MirrorHost(cfg))
	if err != nil {
		return zero, err
	}
	ceph, repo, err := lockedImage(l, "ceph", MirrorHost(cfg))
	if err != nil {
		return zero, err
	}
	observer := cephreadiness.ObserverConfig{Policy: cephreadiness.Policy{Enabled: true, Profile: cfg.Profile, Conformance: true, ExistingCluster: true, Store: "officina", GitRevision: cfg.Git.Revision, ProducerDigest: producer.Digest}, CephImage: repo + ":" + ceph.Version + "@" + ceph.Digest}
	for _, d := range cfg.ExistingCluster.CephDevices {
		observer.Devices = append(observer.Devices, cephreadiness.Device{Node: d.Node, Device: d.Device})
	}
	if _, err := cephreadiness.DesiredMetadata(observer); err != nil {
		return zero, err
	}
	return observer, nil
}
