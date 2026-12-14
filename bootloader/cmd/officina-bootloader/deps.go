// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/inventory"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/replan"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/versions"
)

// Paths inside the deployer container.
const (
	defaultStateDir = "/var/lib/officina-bootloader"
	defaultFSRoot   = "/"
)

var (
	// errNoCluster means that no cluster exists yet (a fresh lab).
	errNoCluster = errors.New("no cluster exists yet")
	// errIdentityUnavailable means that the identity provider exists but
	// cannot be reached; only then is --unverified-identity accepted.
	errIdentityUnavailable = errors.New("the identity provider cannot be reached")
	// errNoIdentityProvider means that the lab has no identity provider yet,
	// so the operator is the declared, unverified name.
	errNoIdentityProvider = errors.New("the lab has no identity provider yet")
	// errNoExistingAdmin means that a lab on an existing cluster has no
	// administrator kubeconfig wired.
	errNoExistingAdmin = errors.New("the existing cluster's administrator kubeconfig is not wired")
)

// deps are the parts of the program that tests replace. A nil field is
// filled with the production implementation once the lab configuration is
// known.
type deps struct {
	stdout io.Writer
	stderr io.Writer
	verify func(context.Context) (buildinfo.Identity, error)

	// stateDir is the deployer's state volume; fsRoot the root below which
	// configured paths are read.
	stateDir string
	fsRoot   string

	transport remote.Transport
	// kube returns the cluster, or errNoCluster on a fresh lab.
	kube func(context.Context) (kubernetes.Interface, error)

	ansible planner.AnsibleRunner
	tofu    planner.TofuRunner
	addons  planner.AddonDiffer
	gitops  planner.GitOpsDiffer
	// stage1 lists stage 1's changes on an existing cluster; nil means the
	// existing-cluster stage of this release.
	stage1 planner.Stage1Differ

	preflight func(context.Context, preflightInput) (planner.Environment, error)
	// signIn runs the device sign-in for officina-bootloader.
	signIn func(context.Context) (planner.Operator, error)
	// identityHealthy is the identity-provider check of
	// --unverified-identity; nil means signIn's answer decides.
	identityHealthy func(context.Context) bool
	// installed tells whether the lab is installed, so that its identity
	// provider exists; it reads the state volume only.
	installed func() bool
	// certificate obtains the run's one-hour client certificate over SSH
	// from the signing script of the first server: the only cluster
	// credential of a run accepted with --unverified-identity.
	certificate func(context.Context) (*identity.Credential, error)
	// deviceFlow is the login command's device sign-in for a lab zone and
	// run; nil means the lab's identity provider.
	deviceFlow func(zone, runID string) *identity.DeviceFlow

	// s3Endpoint and s3Credentials reach the audit and evidence buckets as
	// evidence-writer.
	s3Endpoint    string
	s3Credentials func(context.Context) (s3Credentials, error)
	// s3HTTP is the HTTP client of the S3 requests: it trusts the lab CA.
	s3HTTP *http.Client

	// s3RoleCredentials returns credentials of a named object store role
	// (export-reader for destroy).
	s3RoleCredentials func(ctx context.Context, role string) (s3Credentials, error)
	// operatorToken keeps the device sign-in of the run: its access token
	// is the only web identity of the object store roles. wire creates it;
	// it is closed when the command ends.
	operatorToken *operatorToken
	// reset runs the lab reset playbook on every server.
	reset func(ctx context.Context) error

	// getenv reads the environment (fault points of a test lab); nil means
	// os.Getenv.
	getenv func(string) string

	// registry checks that the lab registry answers, before a new server
	// is planned to join.
	registry func(context.Context) error

	runSmoke func(context.Context, smokeInput) (smokeOutcome, error)
	// shares reads share sets typed by the operator; nil means the
	// terminal.
	shares openbao.ShareReader
	// signatures tells whether a lab registry reference is signed, for the
	// component manifest of the evidence record.
	signatures inventory.Signatures
	// secretMeta reads the managed secrets' rotatedAt with the deployer's
	// metadata-only policy; errNoSecretMetadata when the secret store
	// cannot be reached yet.
	secretMeta func(context.Context) (planner.MetadataReader, error)
	now        func() time.Time

	// interrupt returns the context of the command: it ends when the
	// deployer is told to stop. Nil means on SIGINT or SIGTERM.
	interrupt func(parent context.Context) (context.Context, context.CancelFunc)

	// applyStages are the stages apply runs; nil means the stages of this
	// release.
	applyStages []stages.Stage
	// cluster is the run's cluster credential when wired for production.
	cluster *clusterCredential
}

// preflightInput is what the preflight reads.
type preflightInput struct {
	Config    *config.Config
	Transport remote.Transport
	Kube      kubernetes.Interface
	FileRoot  string
	StateDir  string
}

// smokeInput is what the smoke checks need.
type smokeInput struct {
	Config *config.Config
	Kube   kubernetes.Interface
	RunID  string
	// Kubeconfig is the run's cluster credential file, ConfigPath the lab
	// configuration file, both inside the container.
	Kubeconfig string
	ConfigPath string
	// CAFile is the lab CA certificate, which the lab's endpoints chain to.
	CAFile string
	// InApply is set when the suite runs as stage 5 of apply, before this
	// run's evidence record is written.
	InApply bool
	// RegistryReader is the file in the run directory with the read-only
	// registry account of the run ("<user>:<password>"), when it has one.
	RegistryReader string
	// StateDir is the deployer's state volume (install-state.json).
	StateDir string
	// RecordHeader is the file in the run directory with this run's
	// evidence record header (its signing key), when the run has the key.
	RecordHeader string
	// Stage3StartedAt is this run's stage-3 start, zero when stage 3 did
	// not run; smoke.secret-age uses it on a first install.
	Stage3StartedAt time.Time
	// Plan and Versions are the session's planner and component manifest,
	// which smoke.replan and smoke.versions run in-process.
	Plan     func(context.Context) (replan.Summary, error)
	Versions func(context.Context) (versions.Manifest, error)
	// OperatorToken returns the signed-in operator's access token of the
	// run, with which smoke.sts probes the deployer's evidence roles.
	OperatorToken func(context.Context) (string, error)
}

// smokeOutcome is the result of the smoke suite: the verdict and every
// check by its public name.
type smokeOutcome struct {
	Passed bool
	Checks []evidence.CheckResult
}

// s3Credentials are temporary credentials of an object store role.
type s3Credentials struct {
	AccessKey    string
	SecretKey    string
	SessionToken string
}

// String never shows the secret parts.
func (c s3Credentials) String() string { return "s3Credentials{AccessKey:" + c.AccessKey + "}" }

func defaultDeps() deps {
	return deps{
		stdout: os.Stdout,
		stderr: os.Stderr,
		verify: func(ctx context.Context) (buildinfo.Identity, error) {
			return buildinfo.Verify(ctx, buildinfo.DefaultOptions())
		},
		stateDir: defaultStateDir,
		fsRoot:   defaultFSRoot,
		now:      time.Now,
	}
}
