// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// Files of stage 3 in the deployer image (variables only for tests).
var (
	managedSecretsFile = shareDir + "/charts/platform/handshake/managed-secrets.yaml"
	vulnExceptionsFile = shareDir + "/charts/officina-sdv/vulnerability-exceptions.yaml"
)

// stage3Env are the files and the external operations of stage 3. The
// production values come from defaultStage3Env; tests replace them.
type stage3Env struct {
	// runRoot holds the run's directory (a tmpfs in the container).
	runRoot string
	// managedSecrets and vulnExceptions are the inventories of the
	// deployer's revision; a missing file means the built-in defaults.
	managedSecrets string
	vulnExceptions string
	addonsDir      string
	// resolve looks up the Git host; nil uses the system resolver.
	resolve func(ctx context.Context, host string) ([]net.IPAddr, error)
	// poller bounds every wait of stage 3.
	poller stages.Poller
	// admissionPoller bounds the wait for the admission policies of the
	// run's revision; when it ends the stage goes on.
	admissionPoller stages.Poller
	// dynamic returns a dynamic client with the run's credential.
	dynamic func(ctx context.Context) (dynamic.Interface, error)
	// promoteAll mirrors, scans, gates and signs every locked image.
	promoteAll func(ctx context.Context, o mirror.Options) ([]mirror.Result, error)
	// repoint pre-pulls and re-points the cluster add-ons.
	repoint func(ctx context.Context, o stages.RepointOptions) error
	// applier applies the re-pointed add-ons.
	applier stages.Applier
	// shares reads recovery shares typed by the operator.
	shares openbao.ShareReader
}

func defaultStage3Env(s *session) stage3Env {
	return stage3Env{
		runRoot:        runRoot,
		managedSecrets: managedSecretsFile,
		vulnExceptions: vulnExceptionsFile,
		addonsDir:      addonsDir,
		poller:         stages.Poller{Timeout: 30 * time.Minute, Interval: 10 * time.Second},
		// Argo CD reconciles its first wave within a few minutes.
		admissionPoller: stages.Poller{Timeout: 10 * time.Minute, Interval: 5 * time.Second},
		dynamic:         s.d.cluster.dynamic,
		promoteAll:      mirror.PromoteAll,
		repoint:         stages.RepointAddons,
		applier:         lazyApplier{creds: s.d.cluster},
		shares:          terminalShares{in: os.Stdin, out: s.d.stdout},
	}
}

// lazyStage3 builds stage 3 when it runs, once stages 1 and 2 have created
// the cluster it reads its options from.
type lazyStage3 struct {
	build func(ctx context.Context) (*stages.Stage3, error)
}

func (l lazyStage3) Number() int  { return 3 }
func (l lazyStage3) Name() string { return stages.Stage3Name }

func (l lazyStage3) Run(ctx context.Context, rc *stages.RunContext) error {
	s3, err := l.build(ctx)
	if err != nil {
		return err
	}
	return s3.Run(ctx, rc)
}

// productionStage3 wires the steps of stage 3 to the cluster, OpenBao,
// Harbor, cosign and the servers.
func productionStage3(s *session, l *lock.Lock, stage2 *stages.Stage2, readCA func() ([]byte, []byte, error)) stages.Stage {
	return lazyStage3{build: func(ctx context.Context) (*stages.Stage3, error) {
		return buildStage3(ctx, s, l, stage2, readCA, defaultStage3Env(s))
	}}
}

// stage3Wiring holds what the steps of stage 3 share during one run.
type stage3Wiring struct {
	s          *session
	l          *lock.Lock
	env        stage3Env
	log        *slog.Logger
	caKey      []byte
	caFile     string
	runDir     string
	labHTTP    *http.Client
	mirrorHost string
	exceptions *lock.VulnerabilityExceptions
	harbor     mirror.HarborClient
	// admin is the registry admin account the Harbor client uses.
	admin *registryAdmin
	// openBao reaches openbao-0 through the API server's pod proxy.
	openBao func(ctx context.Context) (*openbao.Client, error)
	// deployerToken is the deployer's own OpenBao token (Kubernetes auth).
	deployerToken string
}

func buildStage3(ctx context.Context, s *session, l *lock.Lock, stage2 *stages.Stage2, readCA func() ([]byte, []byte, error), env stage3Env) (*stages.Stage3, error) {
	w, opts, err := newStage3Wiring(ctx, s, l, readCA, env)
	if err != nil {
		return nil, err
	}
	return w.stage(stage2, opts), nil
}

// newStage3Wiring reads what stage 3 needs from the cluster stages 1 and 2
// created and the deployer's files, and returns the wiring with the options
// of the stage-3 module.
func newStage3Wiring(ctx context.Context, s *session, l *lock.Lock, readCA func() ([]byte, []byte, error), env stage3Env) (*stage3Wiring, stages.Stage3Options, error) {
	var opts stages.Stage3Options
	creds, cfg := s.d.cluster, s.cfg
	kube, err := creds.client(ctx)
	if err != nil {
		return nil, opts, err
	}
	pub, err := stages.SigningKeyPublished(ctx, kube)
	if err != nil {
		return nil, opts, err
	}
	cidrs, err := stages.GitHostCIDRs(ctx, cfg.Git.URL, env.resolve)
	if err != nil {
		return nil, opts, err
	}
	profile, err := config.LoadProfile(profilesDir, cfg.Profile)
	if err != nil {
		return nil, opts, err
	}
	opts = stages.Stage3Options{Signed: pub != "", SigningPublicKey: pub, GitHostCIDRs: cidrs, Profile: profile}
	caPEM, caKey, err := readCA()
	if err != nil {
		return nil, opts, err
	}
	opts.LabCACertificate = string(caPEM)
	runDir := filepath.Join(env.runRoot, s.runID)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, opts, err
	}
	caFile := filepath.Join(runDir, "lab-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		return nil, opts, err
	}
	labHTTP, err := stages.LabHTTPClient(caPEM)
	if err != nil {
		return nil, opts, err
	}
	exceptions, err := loadExceptions(env.vulnExceptions)
	if err != nil {
		return nil, opts, err
	}
	w := &stage3Wiring{
		s: s, l: l, env: env, caKey: caKey, caFile: caFile, runDir: runDir, labHTTP: labHTTP,
		log:        slog.New(slog.NewTextHandler(s.d.stderr, nil)),
		mirrorHost: stages.MirrorHost(cfg),
		exceptions: exceptions,
		openBao: func(ctx context.Context) (*openbao.Client, error) {
			rc, err := clientcmd.BuildConfigFromFlags("", creds.kubeconfig(ctx))
			if err != nil {
				return nil, err
			}
			return stages.OpenBaoPodClient(rc, "openbao-0")
		},
	}
	// issues numbers the run's issue jobs; the account calls issue under its
	// own lock.
	issues := 0
	// The registry admin's use may outlast the run's one-hour certificate:
	// each of its steps asks for the cluster again and gets a renewed one.
	cluster := creds.client
	w.admin = &registryAdmin{
		installTime: func(ctx context.Context) (string, error) {
			kube, err := cluster(ctx)
			if err != nil {
				return "", err
			}
			return stages.HarborAdminPassword(ctx, kube)
		},
		accepted: func(ctx context.Context, password string) (bool, error) {
			return w.harbor.Accepts(ctx, registryAdminUser, password)
		},
		// Without the on-demand jobs the lab is in its first installation;
		// with them, both are needed before a password is issued. A lab
		// whose on-demand jobs cannot be read is neither: it is asked three
		// times, then the stage stops.
		ready: func(ctx context.Context) (bool, error) {
			var err error
			for attempt := 1; attempt <= registryAdminIssueAttempts; attempt++ {
				if attempt > 1 && !pause(ctx, env.poller.Interval) {
					break
				}
				var kube kubernetes.Interface
				if kube, err = cluster(ctx); err != nil {
					continue
				}
				var found bool
				if _, found, err = handshakeManifests(ctx, kube); err != nil {
					continue
				}
				if !found {
					return false, nil
				}
				return true, requireBreakGlassManifests(ctx, kube, "harbor")
			}
			return false, fmt.Errorf("read the lab's on-demand jobs (ConfigMap %s/%s): %w", handshakeNamespace, handshakeJobs, err)
		},
		issue: func(ctx context.Context) (string, error) {
			kube, err := cluster(ctx)
			if err != nil {
				return "", &issueError{err: err}
			}
			issues++
			return issueOneTimePassword(ctx, kube, "harbor", s.runID, issues)
		},
		rotate: func(ctx context.Context) error {
			kube, err := cluster(ctx)
			if err != nil {
				return err
			}
			return rotateBreakGlass(ctx, kube, "harbor", s.runID)
		},
		// A lab whose jobs still run the handshake image before the current
		// one cannot record an admin session once its list is full, and so
		// could never issue the password that brings the current image.
		makeRoom: func(ctx context.Context) error {
			kube, err := cluster(ctx)
			if err != nil {
				return err
			}
			bao, err := w.openBao(ctx)
			if err != nil {
				return err
			}
			token, err := stages.DeployerToken(ctx, kube, bao)
			if err != nil {
				return err
			}
			bao.SetToken(token)
			dropped, err := bao.MakeRoomForAdminSession(ctx)
			if err == nil && dropped > 0 {
				w.log.Info("the registry admin password's entry in the secret store had no room for another admin session of the lab's handshake image; dropped the oldest recorded ones so that this run's job can record its own", "dropped", dropped)
			}
			return err
		},
		writers: &adminWriters{kube: cluster, dynamic: env.dynamic, runID: s.runID, poller: env.poller, log: w.log},
		wait:    env.poller.Interval,
		alerts: func(ctx context.Context) (audit.Alerts, error) {
			kube, err := cluster(ctx)
			return audit.Alerts{Kube: kube}, err
		},
		newAlert: func() audit.Alert {
			a := audit.NewAlert(audit.AccountHarborAdmin, s.d.now(), true)
			a.Operator = audit.AlertOperator{
				Username: s.operator.Username, Verified: s.operator.Verified, DeclaredName: s.operator.DeclaredName, OSUser: s.operator.OSUser,
				Reason: registryAdminReason, RunID: s.runID, Operation: s.run.Operation,
			}
			return a
		},
		audited: func(action, result string) {
			ev := s.run.Action(s.d.now(), action, result, nil)
			ev.What.Target = "harbor"
			s.events = append(s.events, ev)
		},
		now: s.d.now,
		log: w.log,
	}
	w.harbor = mirror.HarborClient{
		URL:         "https://" + w.mirrorHost,
		HTTP:        labHTTP,
		Credentials: w.admin.credentials,
		// A one-time password that a job of the lab replaced is issued again.
		Unauthorized: w.admin.refused,
		RobotName:    "officina-bootloader-" + strings.ToLower(s.runID),
	}
	return w, opts, nil
}

// stage returns stage 3 with the wired steps.
func (w *stage3Wiring) stage(stage2 *stages.Stage2, opts stages.Stage3Options) *stages.Stage3 {
	s, creds := w.s, w.s.d.cluster
	return &stages.Stage3{
		Config: s.cfg, Lock: w.l, Files: stage3Files,
		Options: opts,
		Kube:    creds.client,
		Tofu:    lazyTofuModule{creds: creds},
		PlanDir: filepath.Join(w.runDir, "tofu"),
		Steps: stages.Stage3Steps{
			GenerateSecrets:  w.generateSecrets,
			SecretEnv:        stages.HarborDatabaseEnv,
			AdmissionFirst:   w.admissionFirst,
			ConfigureOpenBao: w.configureOpenBao,
			ConfigureHarbor:  w.configureHarbor,
			Promote:          w.promote,
			Repoint:          w.repoint,
			ReapplyStage2:    stage2.Reapply,
			WaitHealthy:      w.waitHealthy,
		},
		OnSigningKey: func(k string) {
			s.signingKey = k
		},
		Log: w.log,
	}
}

// generateSecrets creates Harbor's internal Secrets, its admin password and
// Argo CD's server key through the Kubernetes API.
func (w *stage3Wiring) generateSecrets(ctx context.Context, kube kubernetes.Interface) error {
	if _, err := stages.EnsureHarborSecrets(ctx, kube, w.log); err != nil {
		return err
	}
	if _, err := stages.EnsureArgoCDServerKey(ctx, kube, w.log); err != nil {
		return err
	}
	// The object store's gateway trusts the cluster CA and the lab CA, for
	// the STS's fetch of the service-account issuer's and the identity
	// provider's keys.
	labCA, err := os.ReadFile(w.caFile)
	if err != nil {
		return fmt.Errorf("read the lab CA for the object store's CA bundle: %w", err)
	}
	changed, err := stages.EnsureIssuerCABundle(ctx, kube, labCA)
	if err == nil && changed && w.log != nil {
		w.log.Info("wrote the cluster CA and the lab CA into the object store's CA bundle and restarted its gateways", "secret", "rook-ceph/"+stages.IssuerCABundleSecret)
	}
	return err
}

// admissionFirst brings the admission policies of an installed lab to the
// run's revision before the secret store's release, and says what it did.
func (w *stage3Wiring) admissionFirst(ctx context.Context, admit func() error) error {
	dyn, err := w.env.dynamic(ctx)
	if err != nil {
		return err
	}
	rev := w.s.cfg.Git.Revision
	res, err := stages.AdmissionFirst(ctx, dyn, rev, admit, w.env.admissionPoller)
	if err != nil || w.log == nil {
		return err
	}
	if res.Moved {
		w.log.Info("moved the root application to this run's revision before the secret store's release, so that its admission policies apply first", "from", res.From, "to", rev)
	}
	if res.Pending != "" {
		w.log.Warn("the admission policies of this run's revision are not in place yet; a release that needs them may be refused", "state", res.Pending, "revision", rev)
	}
	return nil
}

// configureOpenBao initialises, hands over and configures OpenBao through
// the pod proxy, logs the deployer in with Kubernetes auth and writes the
// deployer-owned managed secrets. It returns the signing public key.
func (w *stage3Wiring) configureOpenBao(ctx context.Context, kube kubernetes.Interface) (string, error) {
	s := w.s
	resume := &stages.OpenBaoResume{
		Kube: kube, Client: w.openBao, StateDir: s.d.stateDir, RunID: s.runID,
		CAKeyPEM: w.caKey, Terminal: s.d.stdout, Log: s.d.stderr,
		Shares: w.env.shares, Poller: w.env.poller, ConformanceEnabled: s.cfg.Conformance.Enabled,
		Audit: func(action string) {
			s.events = append(s.events, s.run.Action(s.d.now(), action, audit.ResultSuccess, nil))
		},
		Fault: s.faults.Reach,
	}
	res, err := resume.Run(ctx)
	if err != nil {
		return "", err
	}
	deployer, err := w.openBao(ctx)
	if err != nil {
		return "", err
	}
	if w.deployerToken, err = stages.DeployerToken(ctx, kube, deployer); err != nil {
		return "", err
	}
	deployer.SetToken(w.deployerToken)
	if err := syncManagedSecrets(ctx, kube, deployer, w.env.managedSecrets, s.d.stderr); err != nil {
		return "", err
	}
	return res.PublicKeyPEM, nil
}

// configureHarbor configures the registry as its admin. The promotion that
// follows needs the same account and ends its use; a configuration that
// failed ends it here.
func (w *stage3Wiring) configureHarbor(ctx context.Context) error {
	err := configureHarbor(ctx, w.harbor, w.l, w.exceptions, w.env.poller)
	if err != nil {
		err = andThen(err, w.admin.close(ctx))
	}
	return err
}

// promote mirrors, scans, gates and signs every locked image with the run's
// robot account and cosign through bao.<zone>, trusting the lab CA. It is
// the last step that needs the registry admin account (the run's robot
// account and the scans), so a one-time admin password is rotated when it
// ends, whatever its outcome.
func (w *stage3Wiring) promote(ctx context.Context) (err error) {
	defer func() { err = andThen(err, w.admin.close(ctx)) }()
	kube, err := w.s.d.cluster.client(ctx)
	if err != nil {
		return err
	}
	robot, err := mirror.NewRobot(ctx, w.harbor)
	if err != nil {
		return err
	}
	w.handOverReader(ctx)
	// A failed promotion ends the run before stage 5: its reader is removed
	// now, while the run still holds the admin account (deferred after the
	// account's close, so it runs first).
	defer func() {
		if err != nil && w.s.registryReader != "" {
			w.dropReaders(ctx)
			_ = os.Remove(w.s.registryReader)
			w.s.registryReader = ""
		}
	}()
	key, err := stages.SigningKeyPublished(ctx, kube)
	if err != nil {
		return err
	}
	if key == "" {
		return errors.New("the platform signing public key is not published")
	}
	keyFile := filepath.Join(w.runDir, "cosign.pub")
	if err := os.WriteFile(keyFile, []byte(key), 0o600); err != nil {
		return err
	}
	signer := mirror.CosignSigner{
		OpenBaoAddr:   "https://bao." + w.s.cfg.Lab.DNSZone,
		Token:         func(context.Context) (string, error) { return w.deployerToken, nil },
		PublicKeyFile: keyFile, Robot: &robot, WorkDir: w.runDir, CACertFile: w.caFile,
	}
	_, err = w.env.promoteAll(ctx, mirror.Options{
		Lock: w.l, Exceptions: w.exceptions, MirrorHost: w.mirrorHost, Harbor: w.harbor, Signer: signer,
		Robot: &robot, Transport: w.labHTTP.Transport, Conformance: w.s.cfg.Conformance.Enabled,
	})
	return err
}

// registryReaderFile is the file of the smoke suite's registry account in
// the run directory.
const registryReaderFile = "registry-reader"

// handOverReader creates the smoke suite's read-only registry account while
// the run holds the admin account, and leaves it for stage 5 in the run
// directory, from which it is removed when the command ends. It first
// removes the accounts of earlier runs, ended or interrupted, so that at
// most one exists. The account expires after a day; the registry admin
// account is no longer held when stage 5 ends, so the next run removes it.
// A refusal does not fail the promotion: the registry checks then report
// that the run has no account.
func (w *stage3Wiring) handOverReader(ctx context.Context) {
	w.dropReaders(ctx)
	r, err := w.harbor.CreateReader(ctx, mirror.ReaderPrefix+strings.ToLower(w.s.runID))
	if err == nil {
		path := filepath.Join(w.runDir, registryReaderFile)
		if err = os.WriteFile(path, []byte(r.Name+":"+r.Secret), 0o600); err == nil {
			w.s.registryReader = path
			if w.s.g != nil {
				w.s.g.atExit(func() error { return os.Remove(path) })
			}
			return
		}
	}
	if w.log != nil {
		w.log.Warn("the smoke suite gets no registry account; its registry checks will report it", "error", err)
	}
}

// dropReaders deletes the smoke suite's registry accounts; a failure is
// logged and changes nothing else (the accounts expire after a day).
func (w *stage3Wiring) dropReaders(ctx context.Context) {
	n, err := w.harbor.DeleteReaders(ctx)
	if w.log == nil {
		return
	}
	if err != nil {
		w.log.Warn("could not delete the smoke suite's registry accounts; they expire within a day", "deleted", n, "error", err)
	} else if n > 0 {
		w.log.Info("deleted the smoke suite's registry accounts", "deleted", n)
	}
}

// repoint pre-pulls the signed mirror references of the add-ons on every
// server and re-points the add-ons to them.
func (w *stage3Wiring) repoint(ctx context.Context) error {
	cfg := w.s.cfg
	o := stages.RepointOptions{
		AddonOptions: labAddonOptions(cfg, w.env.addonsDir, w.l, stages.RunningMirror{Host: w.mirrorHost}),
		Nodes:        stages.ServerAddresses(cfg),
		Transport:    w.s.d.transport,
		Applier:      w.env.applier,
	}
	if cfg.ExistingCluster != nil {
		// No server to reach over SSH: pre-pull through Kubernetes.
		o.PrePull = func(ctx context.Context, refs []string) error {
			kube, err := w.s.d.cluster.client(ctx)
			if err != nil {
				return err
			}
			runner, err := stages.MirrorImageRef(w.l, stages.PrePullRunnerComponent, w.mirrorHost)
			if err != nil {
				return err
			}
			return stages.KubePrePull{Kube: kube, Runner: runner}.Run(ctx, refs)
		}
	}
	return w.env.repoint(ctx, o)
}

func (w *stage3Wiring) waitHealthy(ctx context.Context, kube kubernetes.Interface) error {
	// The secret store's pods take a changed pod template only when they
	// are replaced, and nothing else replaces them.
	replaced, err := stages.ReplaceStaleOpenBaoPods(ctx, kube, w.env.poller)
	if len(replaced) > 0 && w.log != nil {
		w.log.Info("replaced the secret store's pods that ran an earlier pod template", "pods", strings.Join(replaced, ", "))
	}
	if err != nil {
		return err
	}
	return stages.WaitWorkloadsReady(ctx, kube, stages.Stage3Namespaces, w.env.poller)
}

// loadExceptions reads the vulnerability exceptions of the deployer's
// revision; without the file no exception applies.
func loadExceptions(path string) (*lock.VulnerabilityExceptions, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return &lock.VulnerabilityExceptions{}, nil
	}
	return lock.LoadVulnerabilityExceptions(path)
}

// syncManagedSecrets writes the deployer-owned managed secrets to OpenBao
// once: Harbor's internal secrets and admin password, Argo CD's server key
// (all read from the Secrets created earlier) and new passwords of the
// identity provider's database roles.
func syncManagedSecrets(ctx context.Context, kube kubernetes.Interface, c *openbao.Client, inventory string, log io.Writer) error {
	values, err := stages.GeneratedValues(ctx, kube)
	if err != nil {
		return err
	}
	if values["keycloak-db"], err = stages.KeycloakDBValues(); err != nil {
		return err
	}
	secrets := openbao.DefaultDeployerSecrets()
	if _, err := os.Stat(inventory); err == nil {
		if secrets, err = openbao.LoadManagedSecrets(inventory); err != nil {
			return err
		}
	}
	w := &openbao.ManagedWriter{Client: c, Secrets: secrets, Log: log}
	_, err = w.Sync(ctx, values)
	return err
}

// configureHarbor creates the projects, the scan-all schedule and the CVE
// allowlist as Harbor's admin, retrying while Harbor starts.
func configureHarbor(ctx context.Context, h mirror.HarborClient, l *lock.Lock, exc *lock.VulnerabilityExceptions, p stages.Poller) error {
	projects := []mirror.Project{
		{Name: lock.MirrorProject, Public: true, AutoScan: true},
		{Name: mirror.IntegrationProjectName, AutoScan: true, PreventSeverity: "critical"},
	}
	// Waiting does not repair an admin account that cannot be obtained.
	var stop *registryAdminError
	err := p.Wait(ctx, "Harbor's API", func(ctx context.Context) (bool, string, error) {
		if err := h.EnsureProject(ctx, projects[0]); err != nil {
			if errors.As(err, &stop) {
				return true, "", nil
			}
			return false, err.Error(), nil
		}
		return true, "", nil
	})
	if stop != nil {
		return stop
	}
	if err != nil {
		return err
	}
	if err := h.EnsureProject(ctx, projects[1]); err != nil {
		return err
	}
	if err := h.SetScanAllSchedule(ctx, mirror.ScanAllSchedule); err != nil {
		return err
	}
	return h.SetCVEAllowlist(ctx, mirror.HarborAllowlist(exc, l, time.Now()))
}
