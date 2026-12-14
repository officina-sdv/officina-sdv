// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package secretage is the smoke check smoke.secret-age: every generated
// secret that the platform can rotate is at most secrets.maxAgeDays old, no
// rotated client secret stays valid beyond its grace period, every path of
// the secret store's platform tree is in the inventory, the scheduled
// rotation ran, and the registry's local admin password was rotated after
// the deployer generated it.
package secretage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the check.
const Name = "smoke.secret-age"

// Check is the registration of smoke.secret-age.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

// InventoryPath is the inventory of generated secrets in the repository.
const InventoryPath = "charts/platform/handshake/managed-secrets.yaml"

const (
	// Grace is how long a rotated client secret may stay valid.
	Grace = 24 * time.Hour
	// MaxRunAge is the longest time since the last scheduled rotation run.
	MaxRunAge = 26 * time.Hour
	// RotationWorkflow is the scheduled rotation.
	RotationWorkflow = "officina-secret-rotation"
)

// Prefixes under kv/officina/ that are not inventory entries.
var unlistedPrefixes = []string{"kv/officina/smoke/", "kv/officina/handover/", "kv/officina/harbor/robots/"}

// rgwUsers are the S3 store users of the dual-key entries.
var rgwUsers = map[string]string{"rgw-audit-collector": "officina-audit-collector", "rgw-admin": "officina-rgw-admin"}

// ErrUnavailable marks a part that cannot run on this lab yet; the part fails.
var ErrUnavailable = errors.New("not available on this lab")

// ErrNotApplicable marks a part that does not apply to an entry, with the
// reason; the part passes and the reason is kept in the details.
var ErrNotApplicable = errors.New("not applicable")

// handshakeClientPath is the secret store entry of the handshake's own
// client, which lives in the master realm.
const handshakeClientPath = "kv/officina/keycloak/handshake-client" //nolint:gosec // a secret store path, not a credential

// masterRealmGrace is why the grace part does not apply to the handshake's
// own client.
const masterRealmGrace = "the master realm uses the same 24-hour rotation policy as realm officina, and nothing the check holds may read it"

// Entry is one inventory entry.
type Entry struct {
	Name     string `json:"name"`
	Path     string `json:"path,omitempty"`
	Location string `json:"location,omitempty"`
	Recovery string `json:"recovery,omitempty"`
	Rotation string `json:"rotation"`
	Reason   string `json:"reason,omitempty"`
	// ConformanceOnly entries exist only on labs with conformance.enabled.
	ConformanceOnly bool `json:"conformanceOnly,omitempty"`
}

// Rotatable reports whether the platform renews the entry by age.
func (e Entry) Rotatable() bool {
	return e.Rotation == "keycloak-grace" || e.Rotation == "dual-key" || e.Rotation == "regenerate-and-roll"
}

// LoadInventory reads the inventory file.
func LoadInventory(path string) ([]Entry, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the repository's inventory
	if err != nil {
		return nil, err
	}
	var doc struct {
		Secrets []Entry `json:"secrets"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return doc.Secrets, nil
}

// Run is a run of the scheduled rotation.
type Run struct {
	Name       string    `json:"name"`
	Phase      string    `json:"phase"`
	FinishedAt time.Time `json:"finishedAt"`
}

// ClientSecret is the state of a confidential client's secret.
type ClientSecret struct {
	// RotatedSecretExpiry is when the previous secret stops being valid,
	// zero when none is valid any more.
	RotatedSecretExpiry time.Time
}

// Source reads the lab. RotatedAt reads metadata only, never a value.
type Source interface {
	Inventory(ctx context.Context) ([]Entry, error)
	MaxAgeDays(ctx context.Context) (int, error)
	RotatedAt(ctx context.Context, path string) (time.Time, bool, error)
	ClientSecret(ctx context.Context, e Entry) (ClientSecret, error)
	RGWKeyCount(ctx context.Context, uid string) (int, error)
	RotationRunning(ctx context.Context) (bool, error)
	KVPaths(ctx context.Context) ([]string, error)
	LastScheduledRun(ctx context.Context) (*Run, error)
	LabAge(ctx context.Context) (time.Duration, error)
	Stage3StartedAt(ctx context.Context) (time.Time, error)
	// ConformanceEnabled reports conformance.enabled of the lab.
	ConformanceEnabled(ctx context.Context) (bool, error)
	Now() time.Time
}

// SecretResult is the age of one entry.
type SecretResult struct {
	Name                string     `json:"name"`
	Rotation            string     `json:"rotation"`
	AgeDays             float64    `json:"ageDays"`
	MaxAgeDays          int        `json:"maxAgeDays,omitempty"`
	RotatedSecretExpiry *time.Time `json:"rotatedSecretExpiry,omitempty"`
	// GraceNotApplicable is why the grace part does not apply, if it does
	// not.
	GraceNotApplicable string `json:"graceNotApplicable,omitempty"`
}

var newSource = func(ctx context.Context, env *checks.Env) (Source, error) { return NewLabSource(ctx, env) }

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(ctx, env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src)
}

func unavailable(p *labkit.Problems, part string, err error) bool {
	if errors.Is(err, ErrUnavailable) {
		p.Addf("%s: %v", part, err)
		return true
	}
	return false
}

// Evaluate reads the inventory and the lab and applies the pass rules.
func Evaluate(ctx context.Context, src Source) (checks.Report, error) {
	var p labkit.Problems
	inv, err := src.Inventory(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	maxAge, err := src.MaxAgeDays(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	now := src.Now()
	secrets := []SecretResult{}
	unlisted := []string{}
	var last *Run
	harbor := map[string]any{}
	report := func() checks.Report {
		return p.Report(map[string]any{"secrets": secrets, "unlisted": unlisted, "lastScheduledRun": last, "harborAdminRotated": harbor})
	}

	conformance, err := src.ConformanceEnabled(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	listed := map[string]bool{}
	absent := map[string]bool{}
	unseal := false
	for _, e := range inv {
		if e.ConformanceOnly && !conformance {
			// Expected absent on a lab without conformance.
			if e.Path != "" {
				absent[e.Path] = true
			}
			continue
		}
		if e.Path != "" {
			listed[e.Path] = true
		}
		switch {
		case e.Rotation == "none" && strings.TrimSpace(e.Reason) == "":
			p.Addf("%s is not rotated and has no reason", e.Name)
		case e.Path == "" && e.Location == "":
			p.Addf("%s has neither a path nor a location", e.Name)
		}
		if e.Name == "openbao-unseal-key" {
			unseal = true
			if e.Recovery == "" {
				p.Addf("openbao-unseal-key has no recovery")
			}
		}
		if !e.Rotatable() || e.Path == "" {
			continue
		}
		r := SecretResult{Name: e.Name, Rotation: e.Rotation, MaxAgeDays: maxAge}
		at, ok, err := src.RotatedAt(ctx, e.Path)
		if unavailable(&p, "secret store metadata", err) {
			return report(), nil
		}
		if err != nil {
			return checks.Report{}, err
		}
		if !ok {
			p.Addf("%s: no entry with rotatedAt at %s", e.Name, e.Path)
			secrets = append(secrets, r)
			continue
		}
		age := now.Sub(at)
		r.AgeDays = float64(int(age.Hours()/24*10)) / 10
		if age > time.Duration(maxAge)*24*time.Hour {
			p.Addf("%s is %.1f days old, more than %d", e.Name, age.Hours()/24, maxAge)
		}
		if e.Rotation == "keycloak-grace" {
			cs, err := src.ClientSecret(ctx, e)
			switch {
			case errors.Is(err, ErrNotApplicable):
				r.GraceNotApplicable = err.Error()
			case unavailable(&p, e.Name+" client secret", err):
			case err != nil:
				return checks.Report{}, err
			case !cs.RotatedSecretExpiry.IsZero():
				exp := cs.RotatedSecretExpiry
				r.RotatedSecretExpiry = &exp
				if exp.After(at.Add(Grace)) {
					p.Addf("%s: the previous client secret stays valid until %s, more than %s after the rotation", e.Name, exp.Format(time.RFC3339), Grace)
				}
			}
		}
		if uid, ok := rgwUsers[e.Name]; ok {
			n, err := src.RGWKeyCount(ctx, uid)
			if err != nil && !unavailable(&p, uid+" keys", err) {
				return checks.Report{}, err
			}
			if n > 1 {
				running, err := src.RotationRunning(ctx)
				if err != nil && !unavailable(&p, "running rotation", err) {
					return checks.Report{}, err
				}
				if !running {
					p.Addf("%s holds %d access keys outside a running rotation", uid, n)
				}
			}
		}
		secrets = append(secrets, r)
	}
	if !unseal {
		p.Addf("openbao-unseal-key is not in the inventory")
	}

	paths, err := src.KVPaths(ctx)
	switch {
	case unavailable(&p, "secret store paths", err):
	case err != nil:
		return checks.Report{}, err
	default:
		for _, path := range paths {
			if absent[path] {
				p.Addf("%s exists on a lab without conformance", path)
				continue
			}
			if listed[path] || slices.ContainsFunc(unlistedPrefixes, func(pre string) bool { return strings.HasPrefix(path, pre) }) {
				continue
			}
			unlisted = append(unlisted, path)
			p.Addf("%s is not in the inventory", path)
		}
	}

	age, err := src.LabAge(ctx)
	if err != nil && !unavailable(&p, "lab age", err) {
		return checks.Report{}, err
	}
	if err == nil && age > 24*time.Hour {
		last, err = src.LastScheduledRun(ctx)
		switch {
		case unavailable(&p, "scheduled rotation", err):
		case err != nil:
			return checks.Report{}, err
		case last == nil:
			p.Addf("the lab is older than one day and %s never ran", RotationWorkflow)
		case last.Phase != "Succeeded" || now.Sub(last.FinishedAt) > MaxRunAge:
			p.Addf("the last scheduled run %s is %s and finished at %s, want Succeeded within %s", last.Name, last.Phase, last.FinishedAt.Format(time.RFC3339), MaxRunAge)
		}
	}

	if err := harborAdmin(ctx, src, inv, &p, harbor); err != nil {
		return checks.Report{}, err
	}
	return report(), nil
}

// harborAdmin checks that the registry's local admin password was rotated
// after stage 3 of the install generated it.
func harborAdmin(ctx context.Context, src Source, inv []Entry, p *labkit.Problems, out map[string]any) error {
	i := slices.IndexFunc(inv, func(e Entry) bool { return e.Name == "harbor-admin" })
	if i < 0 {
		p.Addf("harbor-admin is not in the inventory")
		return nil
	}
	at, ok, err := src.RotatedAt(ctx, inv[i].Path)
	if unavailable(p, "harbor-admin metadata", err) {
		return nil
	}
	if err != nil {
		return err
	}
	stage3, err := src.Stage3StartedAt(ctx)
	if unavailable(p, "install record", err) {
		return nil
	}
	if err != nil {
		return err
	}
	out["rotatedAt"], out["stage3StartedAt"] = at, stage3
	if !ok || !at.After(stage3) {
		p.Addf("harbor-admin was not rotated after the deployer generated it (rotatedAt %s, stage 3 started %s)", at.Format(time.RFC3339), stage3.Format(time.RFC3339))
	}
	return nil
}

// WorkflowGVR is the Argo Workflows Workflow resource.
var WorkflowGVR = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "workflows"}

// Metadata reads secret-store metadata, never a value
// (labkit.SecretMetadata on a lab).
type Metadata interface {
	RotatedAt(ctx context.Context, path string) (time.Time, bool, error)
	Paths(ctx context.Context) ([]string, error)
}

// ClientState reads the identity provider's client secret state of realm
// officina (labkit.SmokeAdmin on a lab).
type ClientState interface {
	RotatedSecretExpiry(ctx context.Context, clientID string) (time.Time, error)
}

// ssoSecretPrefix is the secret store path of realm officina's client
// secrets, kv/officina/sso/<client ID>.
const ssoSecretPrefix = "kv/officina/sso/" //nolint:gosec // a secret store path, not a credential

// LabSource reads a running lab. Secret-store metadata is read with the
// runner's metadata-only role and client secret state with the runner's
// view on realm officina's clients, both of which exist only on labs with
// conformance.enabled; the installation records are read as export-reader.
type LabSource struct {
	RepoRoot string
	Kube     *labkit.Kube
	Clock    func() time.Time
	// Lab is the lab's name, below which its records are stored.
	Lab string
	// Records reads the installation records; RecordsErr is why it is
	// missing.
	Records    RecordReader
	RecordsErr error
	// RunStage3 is this run's stage-3 start, zero when the run has none.
	RunStage3 time.Time
	// Metadata reads the secret store; MetadataErr is why it is missing.
	Metadata    Metadata
	MetadataErr error
	// Clients reads the client secret state; ClientsErr is why it is
	// missing.
	Clients    ClientState
	ClientsErr error
	// Keys counts the object store users' access keys; KeysErr is why it
	// is missing.
	Keys    KeyCounter
	KeysErr error
}

// KeyCounter counts a user's access keys through the object store's
// administration API (labkit.Admin on a lab, a read of the user only).
type KeyCounter interface {
	KeyCount(ctx context.Context, uid string) (int, error)
}

// NewLabSource connects to the lab of a run.
func NewLabSource(ctx context.Context, env *checks.Env) (*LabSource, error) {
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	s := &LabSource{RepoRoot: env.RepoRoot, Kube: k, Clock: time.Now, Lab: env.Lab.Name}
	if s.RunStage3, err = runStage3(env.Option(OptionStage3StartedAt)); err != nil {
		return nil, err
	}
	// The installation records are one part of the check: without them
	// that part is unavailable.
	if r, err := labkit.RoleS3(ctx, env, k, "export-reader", time.Hour); err != nil {
		s.RecordsErr = err
	} else {
		s.Records = r
	}
	m, err := labkit.NewSecretMetadata(ctx, env, k)
	switch {
	case errors.Is(err, labkit.ErrNeedsConformance):
		s.MetadataErr = err
	case err != nil:
		return nil, err
	default:
		s.Metadata = m
	}
	// The client secret state is one part of the check: when the runner's
	// identity-provider client cannot be used, that part is unavailable.
	if a, err := labkit.NewSmokeAdmin(ctx, env, k); err != nil {
		s.ClientsErr = err
	} else {
		s.Clients = a
	}
	// The key counts use the administration key smoke.sts lists the key
	// holders with; without it that part is unavailable.
	if endpoint := labkit.S3Endpoint(env); endpoint == "" {
		s.KeysErr = errors.New("no object store endpoint for this run")
	} else if admin, err := labkit.RGWAdmin(ctx, k, endpoint, env.HTTPClient()); err != nil {
		s.KeysErr = err
	} else {
		s.Keys = admin
	}
	return s, nil
}

func (s *LabSource) metadata() (Metadata, error) {
	if s.Metadata != nil {
		return s.Metadata, nil
	}
	if s.MetadataErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, s.MetadataErr)
	}
	return nil, needs("a metadata-only secret store credential for the runner")
}

// ConformanceEnabled reads conformance.enabled from the root application.
func (s *LabSource) ConformanceEnabled(ctx context.Context) (bool, error) {
	app, err := s.Kube.Dynamic.Resource(labkit.ApplicationGVR).Namespace("argocd").Get(ctx, "officina-sdv", metav1.GetOptions{})
	if err != nil {
		return false, err
	}
	v, ok, err := unstructured.NestedBool(app.Object, "spec", "source", "helm", "valuesObject", "conformance", "enabled")
	if err != nil || !ok {
		return false, nil
	}
	return v, nil
}

func needs(what string) error { return fmt.Errorf("%w: needs %s", ErrUnavailable, what) }

// Inventory reads the inventory of the deployer's revision.
func (s *LabSource) Inventory(context.Context) ([]Entry, error) {
	return LoadInventory(filepath.Join(s.RepoRoot, filepath.FromSlash(InventoryPath)))
}

// MaxAgeDays reads secrets.maxAgeDays from the root application.
func (s *LabSource) MaxAgeDays(ctx context.Context) (int, error) {
	app, err := s.Kube.Dynamic.Resource(labkit.ApplicationGVR).Namespace("argocd").Get(ctx, "officina-sdv", metav1.GetOptions{})
	if err != nil {
		return 0, err
	}
	n, ok := labkit.NestedInt(app.Object, "spec", "source", "helm", "valuesObject", "secrets", "maxAgeDays")
	if !ok || n == 0 {
		return 30, nil
	}
	return int(n), nil
}

// RotatedAt implements Source.
func (s *LabSource) RotatedAt(ctx context.Context, path string) (time.Time, bool, error) {
	m, err := s.metadata()
	if err != nil {
		return time.Time{}, false, err
	}
	return m.RotatedAt(ctx, path)
}

// ClientSecret implements Source for the clients of realm officina, whose
// secrets are at kv/officina/sso/<client ID>. The handshake's own client of
// the master realm is not applicable: that realm uses the same rotation
// policy and nothing the check holds may read it. Any other entry is
// unavailable.
func (s *LabSource) ClientSecret(ctx context.Context, e Entry) (ClientSecret, error) {
	if e.Path == handshakeClientPath {
		return ClientSecret{}, fmt.Errorf("%w: %s", ErrNotApplicable, masterRealmGrace)
	}
	clientID, ok := strings.CutPrefix(e.Path, ssoSecretPrefix)
	if !ok || clientID == "" || strings.Contains(clientID, "/") {
		return ClientSecret{}, needs("read access to the master realm's client secret state (the runner reads realm officina only)")
	}
	if s.Clients == nil {
		if s.ClientsErr != nil {
			return ClientSecret{}, fmt.Errorf("%w: %w", ErrUnavailable, s.ClientsErr)
		}
		return ClientSecret{}, needs("the runner's identity-provider client")
	}
	exp, err := s.Clients.RotatedSecretExpiry(ctx, clientID)
	if err != nil {
		// A refused read fails this part with its reason, not the check.
		return ClientSecret{}, fmt.Errorf("%w: client %s: %w", ErrUnavailable, clientID, err)
	}
	return ClientSecret{RotatedSecretExpiry: exp}, nil
}

// RGWKeyCount implements Source. A refused read fails this part with its
// reason, not the check.
func (s *LabSource) RGWKeyCount(ctx context.Context, uid string) (int, error) {
	if s.Keys == nil {
		if s.KeysErr != nil {
			return 0, fmt.Errorf("%w: %w", ErrUnavailable, s.KeysErr)
		}
		return 0, needs("the S3 store's administration API")
	}
	n, err := s.Keys.KeyCount(ctx, uid)
	if err != nil {
		return 0, fmt.Errorf("%w: user %s: %w", ErrUnavailable, uid, err)
	}
	return n, nil
}

// RotationRunning reports whether a rotation workflow is running.
func (s *LabSource) RotationRunning(ctx context.Context) (bool, error) {
	wfs, err := s.Kube.List(ctx, WorkflowGVR, "officina-handshake")
	if err != nil {
		return false, err
	}
	for _, w := range wfs {
		if strings.HasPrefix(w.GetName(), RotationWorkflow) && labkit.NestedString(w.Object, "status", "phase") == "Running" {
			return true, nil
		}
	}
	return false, nil
}

// KVPaths implements Source.
func (s *LabSource) KVPaths(ctx context.Context) ([]string, error) {
	m, err := s.metadata()
	if err != nil {
		return nil, err
	}
	return m.Paths(ctx)
}

// LastScheduledRun returns the newest finished run started by the
// CronWorkflow.
func (s *LabSource) LastScheduledRun(ctx context.Context) (*Run, error) {
	wfs, err := s.Kube.List(ctx, WorkflowGVR, "officina-handshake")
	if err != nil {
		return nil, err
	}
	var last *Run
	for _, w := range wfs {
		if w.GetLabels()["workflows.argoproj.io/cron-workflow"] != RotationWorkflow {
			continue
		}
		fin, err := time.Parse(time.RFC3339, labkit.NestedString(w.Object, "status", "finishedAt"))
		if err != nil {
			continue
		}
		if last == nil || fin.After(last.FinishedAt) {
			last = &Run{Name: w.GetName(), Phase: labkit.NestedString(w.Object, "status", "phase"), FinishedAt: fin}
		}
	}
	return last, nil
}

// LabAge is the age of the cluster's kube-system namespace.
func (s *LabSource) LabAge(ctx context.Context) (time.Duration, error) {
	ns, err := s.Kube.Core.CoreV1().Namespaces().Get(ctx, "kube-system", metav1.GetOptions{})
	if err != nil {
		return 0, err
	}
	return s.Now().Sub(ns.CreationTimestamp.Time), nil
}

// Now implements Source.
func (s *LabSource) Now() time.Time { return s.Clock() }
