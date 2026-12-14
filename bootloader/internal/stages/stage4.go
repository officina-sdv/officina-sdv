// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sort"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/internal/cephreadiness"
)

// Stage4Name is the name of the fourth stage: GitOps.
const Stage4Name = "stage4"

// RootApplication is the single root Application of the lab.
const RootApplication = "officina-sdv"

// Where stage 4 reads the GitOps and storage state.
const (
	cephNamespace = "rook-ceph"
	cephHealthOK  = "HEALTH_OK"
)

var (
	applicationResource = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applications"}
	cephClusterResource = schema.GroupVersionResource{Group: "ceph.rook.io", Version: "v1", Resource: "cephclusters"}
)

// Stage4 waits until Argo CD has reconciled the root application and every
// child at the configured Git revision (Argo CD starts a wave only when the
// previous one is healthy) and the Ceph cluster reports HEALTH_OK. Its only
// change is to end, while it waits, any sync operation still running at
// another revision or with values older than its Application's; it reports
// each one it ended. After the hand-over it records on the state volume that
// the identity provider signs operators in.
type Stage4 struct {
	Config    *config.Config
	Readiness *cephreadiness.ObserverConfig
	// Dynamic returns a dynamic client with the run's credential.
	Dynamic func(ctx context.Context) (dynamic.Interface, error)
	Poller  Poller
	Log     *slog.Logger
	// Handover hands the first administrator's one-time password over
	// after the health wait and before the rotation; nil skips it.
	Handover interface {
		Run(ctx context.Context) error
	}
	// IdentityProvider confirms and records, after the hand-over, that the
	// identity provider signs the deployer's operators in; nil skips it.
	IdentityProvider func(ctx context.Context) error
	// Rotation renews the managed secrets the plan lists as overdue, after
	// the health wait; nil skips it.
	Rotation *SecretRotation
}

// Number implements Stage.
func (s *Stage4) Number() int { return 4 }

// Name implements Stage.
func (s *Stage4) Name() string { return Stage4Name }

// Run implements Stage.
func (s *Stage4) Run(ctx context.Context, rc *RunContext) error {
	if s.Config.PoC.CephAuthWarningReadiness.Enabled && s.Readiness == nil {
		return errors.New("missing trusted readiness configuration")
	}
	// The waits of this stage may outlast the run's cluster certificate:
	// every attempt and every step asks for the cluster again, and so goes
	// on with the renewed certificate.
	cluster := func(ctx context.Context) (dynamic.Interface, error) {
		dyn, err := s.Dynamic(ctx)
		if err != nil {
			return nil, fmt.Errorf("stage 4 needs the cluster: %w", err)
		}
		return dyn, nil
	}
	if _, err := cluster(ctx); err != nil {
		return err
	}
	p := s.Poller
	if p.Timeout == 0 {
		p.Timeout = 60 * time.Minute
	}
	if p.Interval == 0 {
		p.Interval = 15 * time.Second
	}
	rev := s.Config.Git.Revision
	// A sync operation still running at another revision (an earlier run's,
	// retrying without end), or with values older than its Application's,
	// would keep its Application from this run. The root application gives
	// its children their new values while this wait runs, so every attempt
	// looks again.
	if err := p.Wait(ctx, "GitOps applications at "+rev, func(ctx context.Context) (bool, string, error) {
		dyn, err := cluster(ctx)
		if err != nil {
			return false, "", err
		}
		ended, err := EndStaleOperations(ctx, dyn, rev)
		for _, e := range ended {
			if s.Log == nil {
				continue
			}
			if e.Revision != rev {
				s.Log.Warn("ended a sync operation at another revision", "application", e.Application, "revision", shortRev(e.Revision), "target", shortRev(rev))
			} else {
				s.Log.Warn("ended a sync operation with values older than its application's; Argo CD starts one with the current values", "application", e.Application, "revision", shortRev(rev))
			}
		}
		if err != nil {
			return false, "", err
		}
		return ApplicationsHealthy(ctx, dyn, rev)
	}); err != nil {
		return err
	}
	if err := p.Wait(ctx, "Ceph health", func(ctx context.Context) (bool, string, error) {
		dyn, err := cluster(ctx)
		if err != nil {
			return false, "", err
		}
		return s.storageHealthy(ctx, dyn)
	}); err != nil {
		return err
	}
	if s.Log != nil {
		s.Log.Info("GitOps applications synced and healthy, Ceph healthy", "revision", rev)
	}
	// The storage state is read again, with the cluster as the run reaches
	// it now, before each step that changes stored secrets.
	freshStorage := func() error {
		dyn, err := cluster(ctx)
		if err != nil {
			return err
		}
		return s.freshStorage(ctx, dyn)
	}
	if s.Handover != nil {
		if err := freshStorage(); err != nil {
			return err
		}
		if err := s.Handover.Run(ctx); err != nil {
			return err
		}
	}
	if s.IdentityProvider != nil {
		if err := s.IdentityProvider(ctx); err != nil {
			return fmt.Errorf("identity provider: %w", err)
		}
	}
	if s.Rotation == nil || rc == nil {
		return nil
	}
	if err := freshStorage(); err != nil {
		return err
	}
	rotated, err := s.Rotation.Run(ctx, rc.Plan)
	for _, c := range rotated {
		if cerr := rc.Change(Change{Layer: LayerInfrastructure, Stage: c.Stage, Resource: c.Resource, Action: c.Action}); cerr != nil {
			return cerr
		}
	}
	return err
}

// EndedOperation is a sync operation stage 4 ended.
type EndedOperation struct {
	Application string
	Revision    string
}

// terminating is the patch with which Argo CD's terminate-op ends an
// Application's running operation.
var terminating = []byte(`{"status":{"operationState":{"phase":"Terminating"}}}`)

// EndStaleOperations ends every sync operation that Argo CD runs at a
// revision other than the target, or with another source than its
// Application's spec, and returns the ones it ended.
//
// Argo CD records the spec's source in an automated operation when it
// starts it and uses that source in every retry, so an operation started
// before the Application received new values keeps retrying the earlier
// ones. Once ended, Argo CD starts a new operation with the current source
// (it compares the spec with the source of the last attempt).
func EndStaleOperations(ctx context.Context, dyn dynamic.Interface, revision string) ([]EndedOperation, error) {
	list, err := dyn.Resource(applicationResource).Namespace(ArgoCDNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	var ended []EndedOperation
	for _, a := range list.Items {
		phase, _, _ := unstructured.NestedString(a.Object, "status", "operationState", "phase")
		rev, _, _ := unstructured.NestedString(a.Object, "status", "operationState", "operation", "sync", "revision")
		if phase != "Running" || (rev == revision && !outdatedSource(a)) {
			continue
		}
		if _, err := dyn.Resource(applicationResource).Namespace(ArgoCDNamespace).Patch(ctx, a.GetName(), types.MergePatchType, terminating, metav1.PatchOptions{}); err != nil {
			return ended, fmt.Errorf("end the sync operation of %s at %s: %w", a.GetName(), shortRev(rev), err)
		}
		ended = append(ended, EndedOperation{Application: a.GetName(), Revision: rev})
	}
	return ended, nil
}

// outdatedSource reports whether an Application's sync operation recorded
// a source (or sources) other than its spec's. An operation without a
// recorded source uses the spec's and is never outdated.
func outdatedSource(a unstructured.Unstructured) bool {
	op, _, _ := unstructured.NestedMap(a.Object, "status", "operationState", "operation", "sync")
	spec, _, _ := unstructured.NestedMap(a.Object, "spec")
	if op["source"] == nil && op["sources"] == nil {
		return false
	}
	for _, field := range []string{"source", "sources"} {
		if !reflect.DeepEqual(withoutEmpty(op[field]), withoutEmpty(spec[field])) {
			return true
		}
	}
	return false
}

// withoutEmpty returns a JSON value without its empty strings, false, zero
// numbers, empty maps and empty lists, at any depth: Argo CD writes the
// source it records without the empty fields that the spec may carry, so
// only the rest tells two sources apart.
func withoutEmpty(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range t {
			if e = withoutEmpty(e); e != nil {
				out[k] = e
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []any:
		out := make([]any, 0, len(t))
		for _, e := range t {
			out = append(out, withoutEmpty(e))
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case string:
		if t == "" {
			return nil
		}
	case bool:
		if !t {
			return nil
		}
	case int64:
		if t == 0 {
			return nil
		}
	case float64:
		if t == 0 {
			return nil
		}
	}
	return v
}

// appState is the reconciliation state of one Application.
func appState(u unstructured.Unstructured) (sync, health, revision string) {
	sync, _, _ = unstructured.NestedString(u.Object, "status", "sync", "status")
	health, _, _ = unstructured.NestedString(u.Object, "status", "health", "status")
	revision, _, _ = unstructured.NestedString(u.Object, "status", "sync", "revision")
	return sync, health, revision
}

// unfinishedOperation describes an Application's sync operation at the
// revision that has not succeeded: still running, failed or in error. Argo
// CD reports an Application as Synced and Healthy as soon as its objects are
// applied, while the jobs it runs after the sync are still running or have
// failed; only the operation tells. An operation at another revision, or
// none, is not described.
func unfinishedOperation(u unstructured.Unstructured, revision string) (string, bool) {
	phase, _, _ := unstructured.NestedString(u.Object, "status", "operationState", "phase")
	rev, _, _ := unstructured.NestedString(u.Object, "status", "operationState", "operation", "sync", "revision")
	if phase == "" || phase == "Succeeded" || rev != revision {
		return "", false
	}
	message, _, _ := unstructured.NestedString(u.Object, "status", "operationState", "message")
	return fmt.Sprintf("operation %s: %s", phase, orNone(message)), true
}

// notCompared reports whether Argo CD last compared an Application with a
// source (or sources) other than its spec's: its sync and health status then
// still describe the earlier values, and Argo CD refreshes and, with new
// values, syncs it next. An Application without a recorded comparison is
// judged by its status alone.
func notCompared(a unstructured.Unstructured) bool {
	compared, _, _ := unstructured.NestedMap(a.Object, "status", "sync", "comparedTo")
	spec, _, _ := unstructured.NestedMap(a.Object, "spec")
	if compared["source"] == nil && compared["sources"] == nil {
		return false
	}
	for _, field := range []string{"source", "sources"} {
		if !reflect.DeepEqual(withoutEmpty(compared[field]), withoutEmpty(spec[field])) {
			return true
		}
	}
	return false
}

// ApplicationsHealthy reports whether the root Application and every
// Application in argocd are Synced and Healthy at the revision, compared
// with their current source, with no unfinished or failed sync operation at
// it, and describes the ones that are not.
func ApplicationsHealthy(ctx context.Context, dyn dynamic.Interface, revision string) (bool, string, error) {
	list, err := dyn.Resource(applicationResource).Namespace(ArgoCDNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return false, "", err
	}
	var pending []string
	root := false
	for _, a := range list.Items {
		if a.GetName() == RootApplication {
			root = true
		}
		sync, health, rev := appState(a)
		if sync != "Synced" || health != "Healthy" || rev != revision {
			pending = append(pending, fmt.Sprintf("%s (%s, %s, %s)", a.GetName(), orNone(sync), orNone(health), shortRev(rev)))
		} else if notCompared(a) {
			pending = append(pending, a.GetName()+" (current values not compared yet)")
		} else if op, unfinished := unfinishedOperation(a, revision); unfinished {
			pending = append(pending, fmt.Sprintf("%s (%s)", a.GetName(), op))
		}
	}
	if !root {
		return false, "the root application " + RootApplication + " does not exist yet", nil
	}
	sort.Strings(pending)
	return len(pending) == 0, "not reconciled: " + strings.Join(pending, ", "), nil
}

func orNone(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func shortRev(r string) string {
	if r == "" {
		return "no revision"
	}
	if len(r) > 12 {
		return r[:12]
	}
	return r
}

// CephHealthy reports whether the lab's Ceph cluster reports HEALTH_OK.
func CephHealthy(ctx context.Context, dyn dynamic.Interface) (bool, string, error) {
	list, err := dyn.Resource(cephClusterResource).Namespace(cephNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return false, "", err
	}
	switch len(list.Items) {
	case 0:
		return false, "no CephCluster in " + cephNamespace + " yet", nil
	case 1:
	default:
		return false, "", errors.New("more than one CephCluster in " + cephNamespace)
	}
	health, _, _ := unstructured.NestedString(list.Items[0].Object, "status", "ceph", "health")
	return health == cephHealthOK, "Ceph reports " + orNone(health), nil
}

func (s *Stage4) storageHealthy(ctx context.Context, dyn dynamic.Interface) (bool, string, error) {
	if !s.Config.PoC.CephAuthWarningReadiness.Enabled {
		return CephHealthy(ctx, dyn)
	}
	if s.Readiness == nil {
		return false, "", errors.New("missing trusted readiness configuration")
	}
	decision, err := cephreadiness.Guard(ctx, readinessAPI{client: dyn, store: s.Readiness.Policy.Store}, *s.Readiness, time.Now)
	if err != nil {
		return false, "Ceph readiness unavailable or stale", nil
	}
	return true, strings.Join(decision.Warnings, ", "), nil
}
func (s *Stage4) freshStorage(ctx context.Context, dyn dynamic.Interface) error {
	ok, message, err := s.storageHealthy(ctx, dyn)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("storage mutation refused: %s", message)
	}
	if message != "" && s.Log != nil {
		s.Log.Warn("Ceph readiness warnings", "warnings", message)
	}
	return nil
}
