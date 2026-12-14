// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// syncPosition is when Argo CD applies an object: the sync wave of its
// Application in the root application, then the phase of the Application's
// own sync, then the wave inside that phase. The deployer writes before any
// Application exists.
type syncPosition struct {
	deployer bool
	app      string
	appWave  int
	phase    string
	wave     int
}

var phaseRank = map[string]int{"PreSync": 0, "Sync": 1, "PostSync": 2}

func (p syncPosition) String() string {
	if p.deployer {
		return "the deployer, before the first sync"
	}
	return fmt.Sprintf("Application %s (wave %d), %s wave %d", p.app, p.appWave, p.phase, p.wave)
}

// before reports whether everything at p is done when Argo CD reaches q.
func (p syncPosition) before(q syncPosition) bool {
	switch {
	case p.deployer:
		return !q.deployer
	case q.deployer:
		return false
	case p.app != q.app:
		return p.appWave < q.appWave
	case p.phase != q.phase:
		return phaseRank[p.phase] < phaseRank[q.phase]
	}
	return p.wave < q.wave
}

// positionOf reads an object's phase and wave as Argo CD's sync does: the
// phase from argocd.argoproj.io/hook (Sync without it), the wave from
// argocd.argoproj.io/sync-wave, else from helm.sh/hook-weight, else 0. No
// other annotation orders a hook.
func positionOf(app string, appWave int, d map[string]any) syncPosition {
	ann := anyMap(dig(d, "metadata", "annotations"))
	p := syncPosition{app: app, appWave: appWave, phase: "Sync"}
	if hook, _ := ann[hookAnnotation].(string); hook != "" {
		p.phase = strings.TrimSpace(strings.Split(hook, ",")[0])
	}
	for _, key := range []string{"argocd.argoproj.io/sync-wave", "helm.sh/hook-weight"} {
		if n, err := strconv.Atoi(fmt.Sprint(ann[key])); err == nil {
			p.wave = n
			break
		}
	}
	return p
}

// secretWriter names what first writes a path of the secret store: the
// deployer, or a Job of an Application.
type secretWriter struct {
	// path is a path below the kv mount; one that ends in "/" covers every
	// path below it.
	path     string
	deployer bool
	app, job string
}

// secretWriters lists the first writer of every path an ExternalSecret of
// the platform reads. Scheduled rotations are not listed: they replace a
// value that exists and create none.
var secretWriters = []secretWriter{
	{path: "officina/pki/ca", deployer: true},
	{path: "officina/harbor/internal", deployer: true},
	{path: "officina/harbor/secret-key", deployer: true},
	{path: "officina/argocd/server-key", deployer: true},
	{path: "officina/keycloak/db", deployer: true},
	{path: "officina/rgw/sts-key", deployer: true},
	{path: "officina/rgw/audit-collector", app: "handshake-storage", job: "officina-handshake-storage"},
	{path: "officina/harbor/robots/", app: "handshake", job: "officina-handshake-harbor"},
}

func writerOf(path string) *secretWriter {
	for i, w := range secretWriters {
		if w.path == path || strings.HasSuffix(w.path, "/") && strings.HasPrefix(path, w.path) {
			return &secretWriters[i]
		}
	}
	return nil
}

// remoteKeys returns the secret store paths an ExternalSecret reads.
func remoteKeys(es map[string]any) []string {
	var keys []string
	for _, d := range anyList(dig(es, "spec", "data")) {
		if k, ok := dig(anyMap(d), "remoteRef", "key").(string); ok && !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	for _, d := range anyList(dig(es, "spec", "dataFrom")) {
		if k, ok := dig(anyMap(d), "extract", "key").(string); ok && !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	return keys
}

// Argo CD holds an ExternalSecret that cannot read its path as degraded,
// and a sync whose resource is degraded fails before its later waves and
// phases run. An ExternalSecret whose path is first written by a later wave
// or hook of its own Application, or by a later Application, therefore
// never becomes ready: the writer waits for the reader. Every
// ExternalSecret of the platform reads only paths whose first writer is
// done before Argo CD applies it.
func TestEveryExternalSecretFollowsItsWriter(t *testing.T) {
	externalSecretsFollowTheirWriters(t, true)
}

// waitsForTheRelease lists the paths whose ExternalSecret an Application
// other than the writer's renders while the handshake image is not released:
// the Application cannot tell that the writer is not rendered, and its
// ExternalSecret is not ready until the image is released. A new path must
// not join them unnoticed.
var waitsForTheRelease = []string{"officina/rgw/audit-collector"}

// The jobs of the handshake chart are rendered only once its image is
// released. Until then an ExternalSecret that reads what such a job writes
// has no writer: it is never ready, and when it is a hook it fails every
// sync of its Application. The chart that renders the job renders such an
// ExternalSecret only together with it.
func TestNoExternalSecretIsRenderedWithoutItsWriter(t *testing.T) {
	externalSecretsFollowTheirWriters(t, false)
}

// externalSecretsFollowTheirWriters checks the order of every ExternalSecret
// and its first writer, with the handshake image released or not.
func externalSecretsFollowTheirWriters(t *testing.T, released bool) {
	t.Helper()
	appWaves := map[string]int{}
	for _, app := range docsOfKind(renderRootDocs(t), "Application") {
		name, _ := dig(app, "metadata", "name").(string)
		wave, err := strconv.Atoi(fmt.Sprint(dig(app, "metadata", "annotations", "argocd.argoproj.io/sync-wave")))
		if err != nil {
			continue // the root chart orders every Application of a chart by its wave
		}
		appWaves[name] = wave
	}
	apps := renderApplications(t, func(vals map[string]any) {
		if !released {
			setValue(vals, "", "handshake", "image", "digest")
		}
	})
	if job := named(apps["handshake"], "Job", "officina-handshake-harbor"); (job != nil) != released {
		t.Fatalf("the registry job is rendered: %v, with the image released: %v", job != nil, released)
	}
	names := make([]string, 0, len(apps))
	for name := range apps {
		names = append(names, name)
	}
	sort.Strings(names)

	read := 0
	used := map[string]bool{}
	for _, app := range names {
		appWave, ok := appWaves[app]
		for _, es := range docsOfKind(apps[app], "ExternalSecret") {
			what := fmt.Sprintf("ExternalSecret %v/%v", dig(es, "metadata", "namespace"), dig(es, "metadata", "name"))
			if !ok {
				t.Errorf("%s: its Application %s has no sync wave", what, app)
				continue
			}
			reader := positionOf(app, appWave, es)
			keys := remoteKeys(es)
			if len(keys) == 0 {
				t.Errorf("%s reads no path of the secret store that this test knows how to find", what)
			}
			for _, key := range keys {
				read++
				w := writerOf(key)
				if w == nil {
					t.Errorf("%s reads %s, which has no declared first writer", what, key)
					continue
				}
				used[w.path] = true
				writer := syncPosition{deployer: true}
				if !w.deployer {
					job := named(apps[w.app], "Job", w.job)
					if job == nil && !released && app != w.app && slices.Contains(waitsForTheRelease, key) {
						t.Logf("%s | reads %s | no writer until the handshake image is released", what, key)
						continue
					}
					if job == nil {
						t.Errorf("%s reads %s, but Application %s renders no Job %s to write it", what, key, w.app, w.job)
						continue
					}
					writer = positionOf(w.app, appWaves[w.app], job)
				}
				verdict := "follows its writer"
				if !writer.before(reader) {
					verdict = "WAITS FOR A WRITER THAT WAITS FOR IT"
					t.Errorf("%s reads %s in %v, but its first writer runs in %v: the writer never starts while the ExternalSecret is not ready",
						what, key, reader, writer)
				}
				t.Logf("%s | reads %s | reader: %v | writer: %v | %s", what, key, reader, writer, verdict)
			}
		}
	}
	if !released {
		return
	}
	// An empty rendering cannot pass, and the list names nothing unread.
	if read < len(secretWriters) {
		t.Errorf("the platform's ExternalSecrets read %d paths, want at least %d", read, len(secretWriters))
	}
	for _, w := range secretWriters {
		if !used[w.path] {
			t.Errorf("no ExternalSecret reads %s; remove it from the list of writers", w.path)
		}
	}
}

// The order check itself: the deployer is before every Application, an
// earlier Application before a later one, and inside one Application the
// phases and then the waves decide. A writer in the reader's own position
// is not before it.
func TestSyncPositionOrder(t *testing.T) {
	object := func(annotations map[string]any) map[string]any {
		return map[string]any{"metadata": map[string]any{"annotations": annotations}}
	}
	plain := positionOf("clients", 5, object(nil))
	postSync := positionOf("clients", 5, object(map[string]any{hookAnnotation: "PostSync"}))
	// Argo CD does not read this annotation: the hook stays in wave 0.
	weighted := positionOf("clients", 5, object(map[string]any{hookAnnotation: "PostSync", "argocd.argoproj.io/hook-weight": "1"}))
	later := positionOf("clients", 5, object(map[string]any{hookAnnotation: "PostSync", "argocd.argoproj.io/sync-wave": "3"}))
	helm := positionOf("clients", 5, object(map[string]any{hookAnnotation: "PostSync", "helm.sh/hook-weight": "2"}))
	preSync := positionOf("clients", 5, object(map[string]any{hookAnnotation: "PreSync", "argocd.argoproj.io/sync-wave": "-1"}))
	earlierApp := positionOf("storage", 2, object(map[string]any{hookAnnotation: "PostSync"}))
	laterApp := positionOf("api", 6, object(nil))
	deployer := syncPosition{deployer: true}

	cases := []struct {
		name           string
		writer, reader syncPosition
		want           bool
	}{
		{"the deployer writes before any Application", deployer, plain, true},
		{"an earlier Application writes", earlierApp, plain, true},
		{"a later Application writes", laterApp, plain, false},
		{"a hook before the sync writes", preSync, plain, true},
		{"a hook after the sync writes for a synced reader", postSync, plain, false},
		{"a hook after the sync writes for a reader in its own wave", postSync, postSync, false},
		{"an unread weight annotation does not order two hooks", postSync, weighted, false},
		{"a hook after the sync writes for a later hook", postSync, later, true},
		{"the Helm hook weight orders two hooks", postSync, helm, true},
		{"a later hook writes for an earlier one", later, helm, false},
	}
	for _, c := range cases {
		if got := c.writer.before(c.reader); got != c.want {
			t.Errorf("%s: writer %v before reader %v is %v, want %v", c.name, c.writer, c.reader, got, c.want)
		}
	}
}
