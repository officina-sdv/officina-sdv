// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/preflight"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
	"github.com/officina-sdv/officina-sdv/internal/cephreadiness"
)

// shareDir is the root of the deployer's files in its image.
const (
	shareDir      = "/usr/share/officina"
	apiServerPort = "6443"
)

// Locations inside the deployer image, laid out like the repository so that
// the playbook finds the lock and the root chart values by relative path.
// They are variables only so that tests can point them at the repository.
var (
	componentLock = shareDir + "/charts/officina-sdv/components.lock.yaml"
	// bootstrapExceptionsFile is the bootstrap exception list of the root
	// chart, which admission enforces.
	bootstrapExceptionsFile = shareDir + "/charts/officina-sdv/bootstrap-exceptions.yaml"
	// profilesDir holds the profile files of the deployer's revision.
	profilesDir = shareDir + "/" + config.ProfilesDir
	addonsDir   = shareDir + "/bootloader/addons"
	ansibleDir  = shareDir + "/bootloader/ansible"
	tofuDir     = shareDir + "/bootloader/tofu"
	// The image build places the chart archives of the OpenTofu modules
	// (<chart>/chart.tgz) and the locked release manifests here, each
	// verified against the component lock.
	chartArchives     = shareDir + "/chart-archives"
	localPathManifest = shareDir + "/manifests/local-path-storage.yaml"
	// runRoot holds each run's directory: credentials, the inventory and
	// plan files, on the container's tmpfs.
	runRoot = identity.RunDir
)

// unsealVarsFile passes the unseal key to the stage-1 playbook, on the run's
// tmpfs directory, only while the playbook runs.
const unsealVarsFile = "unseal-vars.json"

// moduleFiles are the files the OpenTofu modules read from the image.
var moduleFiles = stages.ModuleFiles{ChartArchives: chartArchives, LocalPathManifest: localPathManifest, PostRender: "/usr/local/bin/officina-bootloader"}

// osUser is the user that runs the deployer inside the container.
func osUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return os.Getenv("USER")
}

// fillDefaults sets the fields every command needs before its configuration
// is read.
func fillDefaults(d *deps) {
	if d.now == nil {
		d.now = time.Now
	}
	if d.stdout == nil {
		d.stdout = os.Stdout
	}
	if d.stderr == nil {
		d.stderr = os.Stderr
	}
}

// wire fills every nil dependency with its production implementation, once
// the lab configuration is known.
func wire(d *deps, cfg *config.Config, runID string) error {
	fillDefaults(d)
	if d.stateDir == "" {
		d.stateDir = defaultStateDir
	}
	if d.fsRoot == "" {
		d.fsRoot = defaultFSRoot
	}
	var creds *clusterCredential
	var keyFile, knownHosts string
	if cfg.ExistingCluster != nil {
		// An existing cluster: no server and no SSH. The administrator
		// kubeconfig is used only to obtain the run's one-hour certificate.
		admin, err := loadExistingAdmin(filepath.Join(d.fsRoot, cfg.ExistingCluster.Kubeconfig.Path))
		if err != nil {
			return err
		}
		creds = &clusterCredential{cfg: cfg, runID: runID, admin: admin}
		creds.obtain = func(ctx context.Context) (*identity.Credential, error) {
			return identity.ExistingClusterCertificate(ctx, identity.ExistingClusterRequest{
				Admin: admin.client, RunID: runID, RunDir: filepath.Join(runRoot, runID), APIServer: admin.server, ClusterCA: admin.ca,
			})
		}
		if d.reset == nil {
			d.reset = stages.ExistingClusterReset(d.stdout)
		}
	} else {
		keyFile = filepath.Join(d.fsRoot, cfg.Access.SSHPrivateKey.Path)
		knownHosts = filepath.Join(d.fsRoot, cfg.Access.KnownHosts)
		if d.transport == nil {
			t, err := remote.NewSSH(remote.SSHConfig{User: cfg.Access.User, KeyFile: keyFile, KnownHostsFile: knownHosts})
			if err != nil {
				return err
			}
			d.transport = t
		}
		creds = &clusterCredential{transport: d.transport, cfg: cfg, runID: runID}
	}
	if d.kube == nil {
		d.kube = creds.client
		d.cluster = creds
	}
	if d.preflight == nil {
		d.preflight = runPreflight
	}
	if d.runSmoke == nil {
		d.runSmoke = suiteSmoke
	}
	caFile := filepath.Join(d.fsRoot, cfg.CertificateAuthority.Certificate)
	if d.installed == nil {
		// The identity provider exists once stage 4 recorded it (or the lab
		// was installed before it was recorded); from then on every command
		// signs its operator in.
		stateDir, now := d.stateDir, d.now
		d.installed = func() bool {
			st, ok, err := stages.NewInstallStateStore(stateDir, now).Load()
			return err == nil && ok && st.IdentityProviderExists()
		}
	}
	if d.certificate == nil {
		d.certificate = creds.certificate
	}
	if d.operatorToken == nil {
		d.operatorToken = &operatorToken{}
	}
	wireObjectStore(d, cfg.Lab.DNSZone, caFile)
	if d.signIn == nil {
		// The device sign-in exists once the identity provider is recorded.
		d.signIn = labSignIn(*d, cfg.Lab.DNSZone, caFile, runID, d.installed, d.operatorToken)
		if d.identityHealthy == nil {
			d.identityHealthy = labIdentityHealthy(cfg.Lab.DNSZone, caFile)
		}
	}
	if d.deviceFlow == nil {
		d.deviceFlow = labDeviceFlow(*d, caFile)
	}
	if d.registry == nil {
		d.registry = labRegistry(cfg.Lab.DNSZone, caFile)
	}
	if d.ansible == nil && cfg.ExistingCluster == nil {
		inv, err := stages.WriteInventory(cfg, filepath.Join(runRoot, runID), keyFile, knownHosts,
			filepath.Join(d.fsRoot, cfg.CertificateAuthority.Certificate))
		if err != nil {
			return err
		}
		d.ansible = stages.Ansible{Playbook: filepath.Join(ansibleDir, "site.yml"), Inventory: inv,
			TempDir:       filepath.Join(runRoot, runID, "ansible"),
			ExtraVarsFile: filepath.Join(runRoot, runID, unsealVarsFile)}
		if d.reset == nil {
			reset := stages.Ansible{Playbook: filepath.Join(ansibleDir, "reset.yml"), Inventory: inv,
				TempDir: filepath.Join(runRoot, runID, "ansible-reset")}
			d.reset = func(ctx context.Context) error { return reset.Run(ctx, "") }
		}
	}
	if d.tofu == nil {
		// The lab CA certificate was checked with the secret files; an
		// unreadable one leaves the input empty.
		labCA, _ := os.ReadFile(filepath.Join(d.fsRoot, cfg.CertificateAuthority.Certificate)) //nolint:gosec // the configured lab CA certificate
		d.tofu = lazyTofu{creds: creds, cfg: cfg, labCA: string(labCA)}
	}
	if d.addons == nil {
		d.addons = lazyAddons{creds: creds, cfg: cfg}
	}
	if d.gitops == nil {
		d.gitops = noGitOps{}
	}
	return nil
}

// clusterCredential obtains the run's client certificate on first use once
// the cluster exists, and keeps it for the run.
type clusterCredential struct {
	transport remote.Transport
	cfg       *config.Config
	runID     string
	// obtain, on an existing cluster, gets the run's certificate through
	// the CSR API with the administrator kubeconfig (admin); on servers it
	// is nil and the certificate comes over SSH from the first server.
	obtain func(context.Context) (*identity.Credential, error)
	admin  *existingAdmin
	// now reads the clock for the certificate's expiry; nil means time.Now.
	now func() time.Time
	// connect builds the client of a credential; nil means from its
	// kubeconfig.
	connect func(*identity.Credential) (kubernetes.Interface, error)

	mu   sync.Mutex
	cred *identity.Credential
	kube kubernetes.Interface
}

// existingAdmin is an existing cluster as its administrator kubeconfig
// reaches it.
type existingAdmin struct {
	client kubernetes.Interface
	server string
	ca     []byte
}

// loadExistingAdmin reads the administrator kubeconfig of an existing
// cluster: the API server and CA of its current context, and a client.
func loadExistingAdmin(path string) (*existingAdmin, error) {
	kc, err := clientcmd.LoadFromFile(path)
	if err != nil {
		return nil, fmt.Errorf("existingCluster.kubeconfig: %w", err)
	}
	ctx, ok := kc.Contexts[kc.CurrentContext]
	if !ok {
		return nil, fmt.Errorf("existingCluster.kubeconfig: no current context")
	}
	cl, ok := kc.Clusters[ctx.Cluster]
	if !ok || cl.Server == "" {
		return nil, fmt.Errorf("existingCluster.kubeconfig: context %s has no cluster", kc.CurrentContext)
	}
	ca := cl.CertificateAuthorityData
	if len(ca) == 0 && cl.CertificateAuthority != "" {
		if ca, err = os.ReadFile(cl.CertificateAuthority); err != nil { //nolint:gosec // named by the administrator kubeconfig
			return nil, fmt.Errorf("existingCluster.kubeconfig: %w", err)
		}
	}
	rc, err := clientcmd.NewDefaultClientConfig(*kc, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("existingCluster.kubeconfig: %w", err)
	}
	client, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return nil, err
	}
	return &existingAdmin{client: client, server: cl.Server, ca: ca}, nil
}

// client returns the cluster, or errNoCluster while RKE2 is not installed on
// the first server (asked again on the next call, since stage 1 installs it).
func (c *clusterCredential) client(ctx context.Context) (kubernetes.Interface, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now
	if c.now != nil {
		now = c.now
	}
	// The certificate lasts an hour and a run may last longer: it is
	// renewed before it ends. A certificate of unknown end is kept.
	renew := c.kube != nil && c.cred != nil && !c.cred.NotAfter.IsZero() && !now().Before(c.cred.NotAfter.Add(-credentialRenewBefore))
	if c.kube != nil && !renew {
		return c.kube, nil
	}
	kube, cred, err := c.fresh(ctx)
	if err != nil {
		if !renew {
			return nil, err
		}
		// A renewal that failed is tried again on the next call; until the
		// certificate ends, it still serves.
		if now().Before(c.cred.NotAfter) {
			return c.kube, nil
		}
		return nil, fmt.Errorf("the run's cluster certificate expired at %s and could not be renewed: %w", c.cred.NotAfter.UTC().Format(time.RFC3339), err)
	}
	c.cred, c.kube = cred, kube
	return kube, nil
}

// credentialRenewBefore is how long before its end the run's certificate is
// renewed.
const credentialRenewBefore = 10 * time.Minute

// keepFresh renews the run's certificate before it ends, until ctx is done:
// it looks at every interval whether the renewal is due. It only renews a
// certificate the run already holds, and never asks a fresh lab for one. A
// renewal that fails is tried again at the next interval.
func (c *clusterCredential) keepFresh(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if c.cachedClient() != nil {
				_, _ = c.client(ctx)
			}
		}
	}
}

// fresh obtains a certificate for the run and builds its client.
func (c *clusterCredential) fresh(ctx context.Context) (kubernetes.Interface, *identity.Credential, error) {
	var cred *identity.Credential
	var err error
	if c.obtain != nil {
		cred, err = c.obtain(ctx)
	} else {
		cred, err = c.serverCertificate(ctx)
	}
	if err != nil {
		return nil, nil, err
	}
	if c.connect != nil {
		kube, err := c.connect(cred)
		return kube, cred, err
	}
	rc, err := clientcmd.BuildConfigFromFlags("", cred.Kubeconfig)
	if err != nil {
		return nil, nil, err
	}
	kube, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return nil, nil, err
	}
	return kube, cred, nil
}

// serverCertificate obtains the run's certificate over SSH from the first
// server, or errNoCluster while RKE2 is not installed there.
func (c *clusterCredential) serverCertificate(ctx context.Context) (*identity.Credential, error) {
	first := c.cfg.Servers[0].Address
	fresh, err := stages.LabIsFresh(ctx, c.transport, []string{first})
	if err != nil {
		return nil, err
	}
	if fresh {
		return nil, errNoCluster
	}
	return identity.ClientCertificate(ctx, identity.CertRequest{
		Transport: c.transport, Host: first, RunID: c.runID,
		RunDir:    filepath.Join(runRoot, c.runID),
		APIServer: "https://" + net.JoinHostPort(first, apiServerPort),
	})
}

// certificate returns the run's client certificate, obtained over SSH from
// the signing script of the first server on first use.
func (c *clusterCredential) certificate(ctx context.Context) (*identity.Credential, error) {
	if _, err := c.client(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cred, nil
}

func (c *clusterCredential) kubeconfig(ctx context.Context) string {
	if _, err := c.client(ctx); err != nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cred.Kubeconfig
}

// productionStages are the stages of this release: stages 1 to 5.
func productionStages(s *session) ([]stages.Stage, error) {
	d, cfg := s.d, s.cfg
	ans, ok := d.ansible.(stages.Ansible)
	existing := cfg.ExistingCluster != nil
	switch {
	case existing && (d.cluster == nil || d.cluster.admin == nil):
		return nil, errors.New("the stages of an existing cluster need its administrator kubeconfig")
	case !existing && (!ok || d.cluster == nil):
		return nil, errors.New("the stages of this release need the production Ansible runner and cluster credential")
	}
	l, err := labLock(cfg)
	if err != nil {
		return nil, err
	}
	creds := d.cluster
	runDir := filepath.Join(runRoot, creds.runID)
	caFile := filepath.Join(d.fsRoot, cfg.CertificateAuthority.Certificate)
	keyFile := filepath.Join(d.fsRoot, cfg.CertificateAuthority.PrivateKey.Path)
	readCA := func() ([]byte, []byte, error) {
		cert, err := os.ReadFile(caFile) //nolint:gosec // path from the validated lab configuration
		if err != nil {
			return nil, nil, err
		}
		key, err := os.ReadFile(keyFile) //nolint:gosec // path from the validated lab configuration
		if err != nil {
			return nil, nil, errors.New("the CA key cannot be read")
		}
		return cert, key, nil
	}
	stage2 := &stages.Stage2{
		Config:  cfg,
		Lock:    l,
		Files:   moduleFiles,
		Kube:    creds.client,
		Tofu:    lazyTofuModule{creds: creds},
		PlanDir: filepath.Join(runDir, "tofu"),
		ReadCA:  readCA,
		CertificateReady: func(ctx context.Context, namespace, name string) (bool, error) {
			dyn, err := creds.dynamic(ctx)
			if err != nil {
				return false, err
			}
			return stages.CertificateReadiness(dyn)(ctx, namespace, name)
		},
		GatewayTLS: func(ctx context.Context) error {
			cert, _, err := readCA()
			if err != nil {
				return err
			}
			return stages.GatewayTLSCheck(cfg, cert)(ctx)
		},
	}
	var stage1 stages.Stage
	if existing {
		stage1 = existingClusterStage1(s, l)
	} else {
		unseal := &stages.UnsealKeyStep{
			Probe: ans.UnsealKeyState,
			HandedOver: func(ctx context.Context) (bool, error) {
				kube, err := creds.client(ctx)
				if errors.Is(err, errNoCluster) {
					return false, nil
				}
				if err != nil {
					return false, err
				}
				return stages.HandoverRecorded(ctx, kube)
			},
			VarsFile: ans.ExtraVarsFile,
			StateDir: d.stateDir,
			RunID:    creds.runID,
			Terminal: d.stdout,
		}
		stage1 = &stages.Stage1{
			Config:  cfg,
			Ansible: ans,
			Kube:    creds.client,
			Applier: lazyApplier{creds: creds},
			Addons:  labAddonOptions(cfg, addonsDir, l, stages.RunningMirror{}),
			AddonMirror: func(ctx context.Context, kube kubernetes.Interface) (stages.RunningMirror, error) {
				return stages.CurrentAddonMirror(ctx, kube, cfg)
			},
			State:  stages.NewInstallStateStore(d.stateDir, d.now),
			Now:    d.now,
			Unseal: unseal,
			Pools:  poolStep(s, d.transport),
		}
	}
	var readiness *cephreadiness.ObserverConfig
	if cfg.PoC.CephAuthWarningReadiness.Enabled {
		value, err := stages.CephObserverConfig(cfg, l)
		if err != nil {
			return nil, err
		}
		readiness = &value
	}
	healthy := d.identityHealthy
	if healthy == nil {
		healthy = labIdentityHealthy(cfg.Lab.DNSZone, filepath.Join(d.fsRoot, cfg.CertificateAuthority.Certificate))
	}
	return []stages.Stage{stage1, stage2, productionStage3(s, l, stage2, readCA), &stages.Stage4{
		Config:    cfg,
		Readiness: readiness,
		Dynamic:   creds.dynamic,
		Log:       slog.New(slog.NewTextHandler(d.stderr, nil)),
		Handover: &stages.FirstAdminHandover{
			Client: func(ctx context.Context) (stages.HandoverStore, error) {
				// After the stage's waits: the cluster as the run reaches
				// it now, on a lab this run installed too.
				if k, err := d.kube(ctx); err == nil {
					s.kube = k
				}
				return s.deployerSecretStore(ctx)
			},
			StateDir: d.stateDir, RunID: s.runID, Term: d.stderr,
		},
		IdentityProvider: confirmIdentityProvider(d.stateDir, d.now, cfg.Lab.Name, cfg.Lab.DNSZone, healthy, d.stderr),
		Rotation: &stages.SecretRotation{
			Workflows:  lazyWorkflows{creds: creds},
			MaxAgeDays: cfg.Secrets.MaxAgeDays,
		},
	}, stage5Slot{}}, nil
}

// lazyWorkflows is the Argo Workflows client of a run. It asks for the
// cluster with the run's credential on every call: the wait for a workflow
// may outlast the run's certificate.
type lazyWorkflows struct{ creds *clusterCredential }

func (l lazyWorkflows) client() stages.ArgoWorkflows {
	return stages.ArgoWorkflows{Cluster: l.creds.dynamic, Poller: stages.Poller{Timeout: time.Hour, Interval: 15 * time.Second}}
}

func (l lazyWorkflows) Submit(ctx context.Context, namespace, template string, params map[string]string) (string, error) {
	return l.client().Submit(ctx, namespace, template, params)
}

func (l lazyWorkflows) Wait(ctx context.Context, namespace, name string) (stages.WorkflowOutcome, error) {
	return l.client().Wait(ctx, namespace, name)
}

// dynamic returns a dynamic client with the run's credential.
func (c *clusterCredential) dynamic(ctx context.Context) (dynamic.Interface, error) {
	kc := c.kubeconfig(ctx)
	if kc == "" {
		return nil, errNoCluster
	}
	rc, err := clientcmd.BuildConfigFromFlags("", kc)
	if err != nil {
		return nil, err
	}
	return dynamic.NewForConfig(rc)
}

// cachedClient returns the cluster client the run already holds, or nil on a
// fresh lab. It never probes a server or the cluster.
func (c *clusterCredential) cachedClient() kubernetes.Interface {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.kube
}

// lazyTofuModule applies the OpenTofu stages with the run's credential.
type lazyTofuModule struct{ creds *clusterCredential }

func (t lazyTofuModule) runner(ctx context.Context) (stages.TofuRunner, error) {
	kc := t.creds.kubeconfig(ctx)
	if kc == "" {
		return stages.TofuRunner{}, errNoCluster
	}
	return stages.TofuRunner{ModulesDir: tofuDir, Kubeconfig: kc}, nil
}

func (t lazyTofuModule) PlanWith(ctx context.Context, stage, planFile string, vars map[string]any) ([]byte, error) {
	r, err := t.runner(ctx)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(planFile), 0o700); err != nil {
		return nil, err
	}
	return r.PlanWith(ctx, stage, planFile, vars)
}

func (t lazyTofuModule) PlanTargets(ctx context.Context, stage, planFile string, vars map[string]any, targets, env []string) ([]byte, error) {
	r, err := t.runner(ctx)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(planFile), 0o700); err != nil {
		return nil, err
	}
	return r.PlanTargets(ctx, stage, planFile, vars, targets, env)
}

func (t lazyTofuModule) ApplyEnv(ctx context.Context, stage, planFile string, env []string) error {
	r, err := t.runner(ctx)
	if err != nil {
		return err
	}
	return r.ApplyEnv(ctx, stage, planFile, env)
}

func (t lazyTofuModule) Apply(ctx context.Context, stage, planFile string) error {
	r, err := t.runner(ctx)
	if err != nil {
		return err
	}
	return r.Apply(ctx, stage, planFile)
}

// lazyApplier applies with the run's credential once the cluster exists.
type lazyApplier struct{ creds *clusterCredential }

func (a lazyApplier) ServerSideApply(ctx context.Context, manifest []byte, fieldManager string) error {
	kc := a.creds.kubeconfig(ctx)
	if kc == "" {
		return errors.New("no cluster credential")
	}
	return stages.KubectlApplier{Kubeconfig: kc}.ServerSideApply(ctx, manifest, fieldManager)
}

// cachedKubeconfig returns the kubeconfig of a credential the run already
// holds, or "" on a fresh lab. It never probes a server or the cluster.
func (c *clusterCredential) cachedKubeconfig() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cred == nil {
		return ""
	}
	return c.cred.Kubeconfig
}

// lazyTofu plans with the kubernetes state backend through the run's
// credential once the cluster exists, and without any backend on a fresh lab.
type lazyTofu struct {
	creds *clusterCredential
	cfg   *config.Config
	// labCA is the lab CA certificate (PEM), a stage-3 input.
	labCA string
}

func (t lazyTofu) Plan(ctx context.Context, stage, planFile string) ([]byte, error) {
	vars, err := tofuInputs(ctx, t.creds, t.labCA, t.cfg, stage)
	if err != nil {
		return nil, err
	}
	r := stages.TofuRunner{ModulesDir: tofuDir, Kubeconfig: t.creds.cachedKubeconfig()}
	return r.PlanWith(ctx, stage, planFile, vars)
}

// labLock loads the component lock as the lab's run uses it: with a test
// lab's conformance.handshakeImage as its officina-handshake entry.
func labLock(cfg *config.Config) (*lock.Lock, error) {
	l, err := lock.Load(componentLock)
	if err != nil {
		return nil, err
	}
	return stages.LabLock(l, cfg)
}

// tofuInputs returns the input variables of an OpenTofu stage for a plan.
// Stage 3 is planned as installed: every image signed, the GitOps releases
// present.
func tofuInputs(ctx context.Context, creds *clusterCredential, labCA string, cfg *config.Config, stage string) (map[string]any, error) {
	l, err := labLock(cfg)
	if err != nil {
		return nil, err
	}
	switch stage {
	case stages.Stage2Name:
		mirror, err := stages.CurrentHelperMirror(ctx, creds.cachedClient(), cfg, l)
		if err != nil {
			return nil, err
		}
		return stages.Stage2Inputs(cfg, l, moduleFiles, mirror)
	case stages.Stage3Name:
		cidrs, err := stages.GitHostCIDRs(ctx, cfg.Git.URL, nil)
		if err != nil {
			return nil, err
		}
		key, err := publishedSigningKey(ctx, creds.cachedClient())
		if err != nil {
			return nil, err
		}
		profile, err := config.LoadProfile(profilesDir, cfg.Profile)
		if err != nil {
			return nil, err
		}
		return stages.Stage3Inputs(cfg, l, stage3Files, stages.Stage3Options{Signed: true, SigningPublicKey: key, GitHostCIDRs: cidrs,
			LabCACertificate: labCA, Profile: profile})
	}
	return nil, nil
}

// stage3Files are the files the stage-3 module reads from the image.
var stage3Files = stages.Stage3Files{
	ModuleFiles:    moduleFiles,
	PlatformCharts: shareDir + "/charts",
}

// publishedSigningKey reads the platform signing public key from the cluster
// the run already holds ("" on a fresh lab or before the secret store).
func publishedSigningKey(ctx context.Context, kube kubernetes.Interface) (string, error) {
	if kube == nil {
		return "", nil
	}
	cm, err := kube.CoreV1().ConfigMaps(stages.SystemNamespace).Get(ctx, openbao.SigningKeyConfigMap, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return cm.Data[openbao.SigningKeyField], nil
}

// lazyAddons diffs the rendered add-ons against the cluster when it exists.
type lazyAddons struct {
	creds *clusterCredential
	cfg   *config.Config
}

func (a lazyAddons) Diff(ctx context.Context) ([]byte, error) {
	l, err := lock.Load(componentLock)
	if err != nil {
		return nil, err
	}
	// The add-ons with the references the cluster runs, so that an installed
	// lab whose add-ons stage 3 re-pointed to the mirror shows no change.
	mirror, err := stages.CurrentAddonMirror(ctx, a.creds.cachedClient(), a.cfg)
	if err != nil {
		return nil, err
	}
	differ := stages.AddonDiffer{Options: labAddonOptions(a.cfg, addonsDir, l, mirror)}
	// On a fresh lab every object is new; the cluster is only asked when the
	// run already holds a credential for it.
	if kc := a.creds.cachedKubeconfig(); kc != "" {
		differ.Live = stages.KubectlApplier{Kubeconfig: kc}.Diff
	}
	return differ.Diff(ctx)
}

// labAddonOptions are the rendering options of the add-ons for the lab: its
// lab values and its DNS zone, which the cluster resolver's in-cluster names
// use. mirror is empty before the add-ons are re-pointed to the lab mirror.
func labAddonOptions(cfg *config.Config, dir string, l *lock.Lock, mirror stages.RunningMirror) stages.AddonOptions {
	return mirror.On(stages.AddonOptions{AddonsDir: dir, Lock: l, LabValues: addonLabValues(cfg), Zone: cfg.Lab.DNSZone})
}

// addonLabValues are the lab values merged over the add-on values: the API
// server as the nodes reach it, the first server or, on an existing kind
// cluster, its control-plane node by name on the cluster's network.
func addonLabValues(cfg *config.Config) map[string]any {
	host := ""
	if ec := cfg.ExistingCluster; ec != nil {
		for _, d := range ec.CephDevices {
			if host == "" || strings.HasSuffix(d.Node, "-control-plane") {
				host = d.Node
			}
		}
	} else {
		host = cfg.Servers[0].Address
	}
	return map[string]any{
		"k8sServiceHost": host,
		"k8sServicePort": apiServerPort,
	}
}

// noGitOps is the GitOps diff of a release without the GitOps engine: there
// is no root application to compare.
type noGitOps struct{}

func (noGitOps) Diff(context.Context, string) ([]byte, error) { return []byte(`{"items": []}`), nil }

func (noGitOps) RootApplications(context.Context, string) ([]byte, error) { return nil, nil }

// runPreflight runs the read-only preflight and returns its results.
func runPreflight(ctx context.Context, in preflightInput) (planner.Environment, error) {
	profile, err := config.LoadProfile(profilesDir, in.Config.Profile)
	if err != nil {
		return planner.Environment{}, err
	}
	opts := preflight.Options{
		Config: in.Config, Profile: profile, Transport: in.Transport, Kube: in.Kube, FileRoot: in.FileRoot,
	}
	if in.Config.ExistingCluster != nil {
		// The existing cluster through the run's certificate, compared with
		// the Kubernetes minor version of the locked RKE2 release.
		minor, err := lockedKubernetesMinor()
		if err != nil {
			return planner.Environment{}, err
		}
		opts.Cluster, opts.KubernetesMinor = in.Kube, minor
	}
	rep, err := preflight.Run(ctx, opts)
	if err != nil {
		return planner.Environment{}, err
	}
	env := planner.Environment{}
	for _, r := range rep.Results {
		env.Preflight = append(env.Preflight, planner.CheckResult{Name: r.Name, Verdict: r.Verdict, Details: r.Details})
	}
	for _, w := range rep.Warnings {
		env.Warnings = append(env.Warnings, planner.Warning{Name: w.Name, Message: w.Message})
	}
	for _, b := range rep.ApplyBlockers {
		env.ApplyBlockers = append(env.ApplyBlockers, planner.Blocker{Name: b.Name, Reason: b.Reason})
	}
	return env, nil
}
