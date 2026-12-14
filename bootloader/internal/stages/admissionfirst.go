// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"encoding/json"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
)

// AdmissionApplication is the Application that delivers the admission
// policies from Git.
const AdmissionApplication = "admission"

// RootApplicationRelease is the stage-3 resource that owns the root
// Application: the run's plan lists its update when the revision changes.
const RootApplicationRelease = "helm_release.root_app[0]"

// AdmissionAhead is what AdmissionFirst did.
type AdmissionAhead struct {
	// Moved reports that the root Application was moved to the revision.
	Moved bool
	// From is the revision the root Application was at before the move.
	From string
	// Pending describes the admission Application when it did not reach the
	// revision in time; empty when it did.
	Pending string
}

// AdmissionFirst brings the admission policies of an installed lab to the
// revision before stage 3 touches the secret store's release.
//
// The policies come from Git: the root Application renders the admission
// Application at the revision it is given. Stage 3 gives it the run's
// revision only in its last phase, after the secret store's release, so a
// release that needs a policy of the new revision would be judged by the
// policy of the old one. AdmissionFirst therefore moves the root Application
// first: the revision of its chart and the revision it passes to its
// children, and nothing else. This is the first part of the update of the
// root Application that the run's plan lists and the last phase completes
// with the run's values; admit admits it through that plan, and a refusal
// leaves the Application as it is. Every Application moves with the root,
// in the order of their waves, admission in the first.
//
// It then waits until the admission Application is synced and healthy at
// the revision. When that does not happen in time it reports what it last
// saw in Pending and returns no error: the stage goes on as it did before
// this step existed, and its later phases can still repair what keeps Argo
// CD from reconciling. A lab without the root Application has no admission
// from Git yet; nothing is moved and nothing is waited for.
func AdmissionFirst(ctx context.Context, dyn dynamic.Interface, revision string, admit func() error, p Poller) (AdmissionAhead, error) {
	var out AdmissionAhead
	apps := dyn.Resource(applicationResource).Namespace(ArgoCDNamespace)
	root, err := apps.Get(ctx, RootApplication, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return out, nil
	}
	if err != nil {
		return out, fmt.Errorf("read the root application %s: %w", RootApplication, err)
	}
	chart, _, _ := unstructured.NestedString(root.Object, "spec", "source", "targetRevision")
	children, _, _ := unstructured.NestedString(root.Object, "spec", "source", "helm", "valuesObject", "git", "revision")
	if chart != revision || children != revision {
		if err := admit(); err != nil {
			return out, err
		}
		patch, err := json.Marshal(map[string]any{"spec": map[string]any{"source": map[string]any{
			"targetRevision": revision,
			"helm":           map[string]any{"valuesObject": map[string]any{"git": map[string]any{"revision": revision}}},
		}}})
		if err != nil {
			return out, err
		}
		if _, err := apps.Patch(ctx, RootApplication, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
			return out, fmt.Errorf("move the root application %s to %s: %w", RootApplication, shortRev(revision), err)
		}
		out.Moved, out.From = true, chart
	}
	last := ""
	err = p.Wait(ctx, "the admission application at "+shortRev(revision), func(ctx context.Context) (bool, string, error) {
		a, err := apps.Get(ctx, AdmissionApplication, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			last = AdmissionApplication + " does not exist yet"
			return false, last, nil
		}
		if err != nil {
			last = err.Error()
			return false, "", err
		}
		sync, health, rev := appState(*a)
		last = fmt.Sprintf("%s (%s, %s, %s)", AdmissionApplication, orNone(sync), orNone(health), shortRev(rev))
		return sync == "Synced" && health == "Healthy" && rev == revision, last, nil
	})
	if err == nil {
		return out, nil
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	out.Pending = last
	return out, nil
}
