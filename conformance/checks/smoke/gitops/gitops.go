// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package gitops is the smoke check smoke.gitops: the root application and
// every child application are Synced and Healthy at the lab's revision, there
// is exactly one root, the waves ran in order and wave 6 is empty.
package gitops

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the check.
const Name = "smoke.gitops"

// OptionGitRevision is the lab's Git revision (git.revision).
const OptionGitRevision = "git-revision"

const (
	waveAnnotation = "argocd.argoproj.io/sync-wave"
	waveLabel      = "officina-sdv.github.io/wave"
	apiWave        = 6
)

// Check is the registration of smoke.gitops.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

// Source lists the Argo CD applications.
type Source interface {
	Applications(ctx context.Context) ([]unstructured.Unstructured, error)
}

type kubeSource struct{ k *labkit.Kube }

func (s kubeSource) Applications(ctx context.Context) ([]unstructured.Unstructured, error) {
	return s.k.List(ctx, labkit.ApplicationGVR, "")
}

var newSource = func(env *checks.Env) (Source, error) {
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	return kubeSource{k}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	rev := env.Option(OptionGitRevision)
	if rev == "" {
		return checks.Report{}, errors.New("the lab's git revision is not known to this run")
	}
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src, rev)
}

// Application is one application of the details.
type Application struct {
	Name     string `json:"name"`
	Wave     int    `json:"wave"`
	Sync     string `json:"sync"`
	Health   string `json:"health"`
	Revision string `json:"revision"`

	root      bool
	waveName  string
	resources int
	// deployments are the full syncs at the lab's revision, from the
	// operation history (none when the application did not change at it).
	deployments []syncRun
}

// syncRun is one full sync of an application, as its history records it.
type syncRun struct{ started, ended time.Time }

// during reports whether d started while the root's sync r ran.
func (d syncRun) during(r syncRun) bool {
	return !d.started.Before(r.started) && !d.started.After(r.ended)
}

// firstDuring returns an application's first deployment that started during
// the root's sync r.
func (a Application) firstDuring(r syncRun) (syncRun, bool) {
	var first syncRun
	found := false
	for _, d := range a.deployments {
		if d.during(r) && (!found || d.started.Before(first.started)) {
			first, found = d, true
		}
	}
	return first, found
}

// waves are the root chart's wave labels and their sync waves.
var waves = map[string]int{"namespaces": 0, "secrets": 1, "databases": 2, "identity": 3, "tools": 4, "clients": 5, "api": 6}

func parse(u unstructured.Unstructured, revision string) Application {
	o := u.Object
	a := Application{
		Name:      u.GetName(),
		Sync:      labkit.NestedString(o, "status", "sync", "status"),
		Health:    labkit.NestedString(o, "status", "health", "status"),
		Revision:  labkit.NestedString(o, "status", "sync", "revision"),
		waveName:  u.GetLabels()[waveLabel],
		resources: len(labkit.NestedSlice(o, "status", "resources")),
	}
	a.root = a.waveName == ""
	a.Wave, _ = strconv.Atoi(u.GetAnnotations()[waveAnnotation])
	for _, h := range labkit.NestedSlice(o, "status", "history") {
		m, ok := h.(map[string]any)
		if !ok {
			continue
		}
		end, err := time.Parse(time.RFC3339, labkit.NestedString(m, "deployedAt"))
		if err != nil {
			continue
		}
		if labkit.NestedString(m, "revision") != revision {
			continue
		}
		start, err := time.Parse(time.RFC3339, labkit.NestedString(m, "deployStartedAt"))
		if err != nil {
			start = end
		}
		a.deployments = append(a.deployments, syncRun{start, end})
	}
	return a
}

// Evaluate applies the pass rules to the applications.
func Evaluate(ctx context.Context, src Source, revision string) (checks.Report, error) {
	items, err := src.Applications(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	var p labkit.Problems
	apps := make([]Application, 0, len(items))
	for _, i := range items {
		apps = append(apps, parse(i, revision))
	}
	sort.Slice(apps, func(i, j int) bool {
		if apps[i].Wave != apps[j].Wave {
			return apps[i].Wave < apps[j].Wave
		}
		return apps[i].Name < apps[j].Name
	})
	roots, apiApps := 0, 0
	for _, a := range apps {
		if a.root {
			roots++
		}
		if a.Sync != "Synced" || a.Health != "Healthy" {
			p.Addf("application %s is %s/%s, want Synced/Healthy", a.Name, a.Sync, a.Health)
		}
		if a.Revision != revision {
			p.Addf("application %s is at revision %q, want %s", a.Name, a.Revision, revision)
		}
		if !a.root && a.Wave == apiWave {
			apiApps++
			if a.resources != 0 {
				p.Addf("wave 6 application %s has %d resources, want none", a.Name, a.resources)
			}
		}
	}
	if roots != 1 {
		p.Addf("%d root applications, want exactly one", roots)
	}
	if apiApps == 0 {
		p.Addf("no wave 6 application")
	}
	p = append(p, waveOrder(apps)...)
	return p.Report(map[string]any{"applications": apps}), nil
}

// waveOrder checks the current ordering: every child's sync wave is the
// wave of its label, and, within each sync of the root application at the
// lab's revision, no child finished a deployment it started during that
// sync before a child of an earlier wave started its own. The root applies
// the waves in order only while its own sync runs; a child synced after it
// (an unchanged child whose source changed is fully synced at the revision
// whenever it next drifts) or during another sync of the root is not part
// of that rollout and is not compared with it. Only the deployments at the
// lab's revision count, so that an upgraded lab is judged on its latest
// rollout, not on the order in which applications were first added; an
// application that did not change at the revision has no deployment at it.
// An application with an empty history (nothing to deploy, never synced by
// an operation) is judged by its sync, health and revision only.
func waveOrder(apps []Application) labkit.Problems {
	var p labkit.Problems
	var rollouts []syncRun
	for _, a := range apps {
		if a.root {
			rollouts = append(rollouts, a.deployments...)
			continue
		}
		if want, ok := waves[a.waveName]; !ok {
			p.Addf("application %s has the unknown wave label %q", a.Name, a.waveName)
		} else if a.Wave != want {
			p.Addf("application %s has sync wave %d, want %d (wave %s)", a.Name, a.Wave, want, a.waveName)
		}
	}
	reported := map[string]bool{}
	for _, r := range rollouts {
		latest := map[int]time.Time{}
		latestApp := map[int]string{}
		first := map[string]syncRun{}
		for _, a := range apps {
			d, ok := a.firstDuring(r)
			if a.root || !ok {
				continue
			}
			first[a.Name] = d
			if d.started.After(latest[a.Wave]) {
				latest[a.Wave], latestApp[a.Wave] = d.started, a.Name
			}
		}
		for _, a := range apps {
			d, ok := first[a.Name]
			if a.root || !ok {
				continue
			}
			for w := range a.Wave {
				if t, ok := latest[w]; ok && d.ended.Before(t) {
					msg := fmt.Sprintf("application %s (wave %d) was deployed at the current revision before %s (wave %d) started", a.Name, a.Wave, latestApp[w], w)
					if !reported[msg] {
						reported[msg] = true
						p = append(p, msg)
					}
				}
			}
		}
	}
	return p
}
