// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const hookAnnotation = "argocd.argoproj.io/hook"

// isHook reports whether Argo CD runs a rendered object as a hook. A hook
// is not part of the state Argo CD compares with the cluster.
func isHook(d map[string]any) bool {
	return dig(d, "metadata", "annotations", hookAnnotation) != nil
}

// handshakeRender is what one Application of the handshake chart renders:
// its hook Jobs by name, and the state Argo CD compares (every object that
// is not a hook), in a fixed order.
type handshakeRender struct {
	hookJobs map[string]string
	compared string
}

// renderHandshakeApplications renders the root chart with the lab values
// after change, and both Applications of the handshake chart with the
// values the root chart gives them.
func renderHandshakeApplications(t *testing.T, change func(vals map[string]any)) map[string]handshakeRender {
	t.Helper()
	data, err := os.ReadFile("../../../../conformance/testdata/charts/lab-values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var vals map[string]any
	if err := yaml.Unmarshal(data, &vals); err != nil {
		t.Fatal(err)
	}
	vals["handshake"] = map[string]any{"image": map[string]any{"digest": testDigest}}
	if change != nil {
		change(vals)
	}
	root := renderChartDocs(t, "charts/officina-sdv", "officina-sdv", "argocd", vals)
	out := map[string]handshakeRender{}
	for _, app := range []string{"handshake-storage", "handshake"} {
		_, appVals := handshakeApp(t, root, app)
		r := handshakeRender{hookJobs: map[string]string{}}
		var compared []string
		for _, d := range renderChartDocs(t, "charts/platform/handshake", app, "officina-handshake", appVals) {
			text, err := yaml.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case !isHook(d):
				compared = append(compared, string(text))
			case d["kind"] == "Job":
				name, _ := dig(d, "metadata", "name").(string)
				r.hookJobs[name] = string(text)
			}
		}
		slices.Sort(compared)
		r.compared = strings.Join(compared, "---\n")
		out[app] = r
	}
	return out
}

// The jobs that do the work of the two handshake Applications, all of them
// hooks that run after a sync. The readiness guard runs before the sync and
// is not one of them.
var handshakeWorkJobs = map[string][]string{
	"handshake-storage": {"officina-handshake-storage"},
	"handshake": {"officina-handshake-sso", "officina-handshake-harbor",
		"officina-handshake-rgw", "officina-handshake-rotate-harbor-admin"},
}

// producerDigestOf returns the producer digest a readiness configuration
// names, which the guard's image must carry.
func producerDigestOf(t *testing.T, config string) string {
	t.Helper()
	var c struct {
		Policy struct{ ProducerDigest string } `json:"policy"`
	}
	if err := json.Unmarshal([]byte(config), &c); err != nil || c.Policy.ProducerDigest == "" {
		t.Fatalf("readiness configuration names no producer digest: %v", err)
	}
	return c.Policy.ProducerDigest
}

func setValue(vals map[string]any, value any, path ...string) {
	for _, k := range path[:len(path)-1] {
		next, _ := vals[k].(map[string]any)
		if next == nil {
			next = map[string]any{}
			vals[k] = next
		}
		vals = next
	}
	vals[path[len(path)-1]] = value
}

// Argo CD starts a sync only when the compared state differs from the
// cluster, and a hook is not part of that state. The handshake image reaches
// a lab after the first sync of both Applications; the jobs that then become
// renderable must change the compared state, or they never run.
func TestHandshakeJobsThatBecomeRenderableStartASync(t *testing.T) {
	before := renderHandshakeApplications(t, func(vals map[string]any) {
		setValue(vals, "", "handshake", "image", "digest")
	})
	after := renderHandshakeApplications(t, nil)
	for app, jobs := range handshakeWorkJobs {
		for _, job := range jobs {
			if _, ok := before[app].hookJobs[job]; ok {
				t.Errorf("Application %s renders Job %s without an image digest", app, job)
			}
			if _, ok := after[app].hookJobs[job]; !ok {
				t.Errorf("Application %s renders no hook Job %s with an image digest", app, job)
			}
		}
		if before[app].compared == after[app].compared {
			t.Errorf("Application %s: its jobs become renderable with the image digest, but the compared state is the same, so no sync starts", app)
		}
	}
}

// A changed input of a hook job changes that job only, unless the compared
// state follows it. Each case names the jobs the input must reach; whatever
// hook job a change reaches, the compared state of its Application must
// change with it.
func TestHandshakeJobInputChangesStartASync(t *testing.T) {
	cases := map[string]struct {
		change func(vals map[string]any)
		// Jobs that must render differently, by Application.
		reaches map[string][]string
	}{
		"image digest": {
			func(vals map[string]any) {
				setValue(vals, "sha256:"+strings.Repeat("ab", 32), "handshake", "image", "digest")
			},
			handshakeWorkJobs,
		},
		"image path": {
			func(vals map[string]any) { setValue(vals, "officina-handshake", "handshake", "image", "path") },
			handshakeWorkJobs,
		},
		"retention": {
			func(vals map[string]any) { setValue(vals, 30, "evidence", "retentionDays") },
			map[string][]string{"handshake-storage": {"officina-handshake-storage"}},
		},
		"key age": {
			func(vals map[string]any) { setValue(vals, 7, "secrets", "maxAgeDays") },
			handshakeWorkJobs,
		},
		"conformance setting": {
			func(vals map[string]any) { setValue(vals, true, "conformance", "enabled") },
			handshakeWorkJobs,
		},
		"administrator e-mail": {
			func(vals map[string]any) { setValue(vals, "other@example.org", "administrator", "email") },
			map[string][]string{"handshake": {"officina-handshake-sso"}},
		},
		"administrator name": {
			func(vals map[string]any) { setValue(vals, "Another Administrator", "administrator", "name") },
			map[string][]string{"handshake": {"officina-handshake-sso"}},
		},
	}
	base := renderHandshakeApplications(t, nil)
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			changed := renderHandshakeApplications(t, c.change)
			for app, jobs := range c.reaches {
				for _, job := range jobs {
					if base[app].hookJobs[job] == changed[app].hookJobs[job] {
						t.Errorf("Application %s: Job %s is the same after the change", app, job)
					}
				}
			}
			for app := range handshakeWorkJobs {
				var differs []string
				for job, text := range changed[app].hookJobs {
					if base[app].hookJobs[job] != text {
						differs = append(differs, job)
					}
				}
				slices.Sort(differs)
				if len(differs) > 0 && base[app].compared == changed[app].compared {
					t.Errorf("Application %s: hook jobs %v change, but the compared state is the same, so no sync starts", app, differs)
				}
			}
		})
	}
}

// The storage job stays a hook after the sync, behind the readiness guard
// that runs before it; what starts the sync is not a hook.
func TestStorageJobStaysBehindTheReadinessGuard(t *testing.T) {
	_, vals := handshakeApp(t, renderRootDocs(t), "handshake-storage")
	setValue(vals, testDigest, "image", "digest")
	config, _ := observerConfigs(t)
	vals["readiness"] = map[string]any{"enabled": true, "config": config,
		"producerImage": "harbor.lab1.example.org/officina-mirror/officina-sdv/officina-handshake@" + producerDigestOf(t, config)}
	docs := renderChartDocs(t, "charts/platform/handshake", "handshake-storage", "officina-handshake", vals)
	job := named(docs, "Job", "officina-handshake-storage")
	if job == nil {
		t.Fatal("no storage Job")
	}
	if phase := dig(job, "metadata", "annotations", hookAnnotation); phase != "PostSync" {
		t.Errorf("storage Job hook %v, want PostSync", phase)
	}
	if !slices.Contains(args(podSpec(t, job)), "--readiness-config=/etc/officina-readiness/config.json") {
		t.Errorf("storage Job arguments %v lack the readiness configuration", args(podSpec(t, job)))
	}
	guard := named(docs, "Job", "handshake-storage-ceph-guard")
	if guard == nil {
		t.Fatal("no readiness guard Job")
	}
	if phase := dig(guard, "metadata", "annotations", hookAnnotation); phase != "PreSync" {
		t.Errorf("readiness guard hook %v, want PreSync", phase)
	}
	compared := 0
	for _, d := range docs {
		if !isHook(d) {
			compared++
		}
	}
	if compared < 2 {
		t.Errorf("the Application compares %d objects, want the service account and what follows the job's inputs", compared)
	}
}
