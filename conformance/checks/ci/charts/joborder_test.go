// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// unreadWeight is an annotation Argo CD does not read: it orders nothing.
const unreadWeight = "argocd.argoproj.io/hook-weight"

// jobDependencies lists, for the jobs that run after a sync of the
// Application handshake, which job must be done before another starts.
var jobDependencies = []struct{ job, after, why string }{
	{"officina-handshake-harbor", "officina-handshake-sso",
		"the registry job reads the client secret the sso job writes"},
	{"officina-handshake-rotate-harbor-admin", "officina-handshake-harbor",
		"both replace the registry's admin password, and the rotation is the last to do so"},
}

// Argo CD runs the hooks of one phase wave by wave and starts a wave only
// when every hook of the previous one has succeeded; hooks of the same wave
// run together. The jobs of the Application handshake depend on each other,
// and several of them read a secret's metadata, change it and write it back
// (the registry job and the rotation both do so for the registry's admin
// password), so no two of them may run together: every job has a wave of
// its own, in the order of the dependencies.
func TestHandshakeJobsRunOneAfterAnother(t *testing.T) {
	docs, _ := renderClients(t)
	position := map[string]syncPosition{}
	for _, name := range handshakeWorkJobs["handshake"] {
		job := named(docs, "Job", name)
		if job == nil {
			t.Fatalf("no Job %s", name)
		}
		position[name] = positionOf("handshake", 5, job)
		t.Logf("Job %s: %v", name, position[name])
	}
	for _, d := range jobDependencies {
		job, okJob := position[d.job]
		after, okAfter := position[d.after]
		if !okJob || !okAfter {
			t.Errorf("the dependency of %s on %s names a job that is not one of the work jobs", d.job, d.after)
			continue
		}
		if !after.before(job) {
			t.Errorf("Job %s runs in %v and Job %s in %v, but %s", d.job, job, d.after, after, d.why)
		}
	}
	names := handshakeWorkJobs["handshake"]
	for i, a := range names {
		for _, b := range names[i+1:] {
			if position[a] == position[b] {
				t.Errorf("Jobs %s and %s both run in %v: Argo CD starts them together", a, b, position[a])
			}
		}
	}
}

// An annotation that Argo CD does not read orders nothing, and one that
// looks like an order misleads whoever reads the manifest: no chart of the
// platform carries it, in a rendered object or in a template.
func TestNoObjectCarriesAnUnreadWeight(t *testing.T) {
	for app, docs := range renderApplications(t, nil) {
		for _, d := range docs {
			if dig(d, "metadata", "annotations", unreadWeight) != nil {
				t.Errorf("Application %s: %v %v carries %s, which Argo CD does not read", app, d["kind"], dig(d, "metadata", "name"), unreadWeight)
			}
		}
	}
	root := "../../../../charts"
	err := filepath.WalkDir(root, func(path string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.Contains(path, "/templates/") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), unreadWeight) {
			t.Errorf("%s names %s, which Argo CD does not read", strings.TrimPrefix(path, root+"/"), unreadWeight)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The comments of the job templates name the order the manifests give: a
// comment that speaks of a weight claims an order nothing enforces.
func TestJobTemplatesDoNotClaimAWeight(t *testing.T) {
	weight := regexp.MustCompile(`(?i)\bweight\b`)
	dir := "../../../../charts/platform/handshake/templates"
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			if weight.MatchString(line) {
				t.Errorf("%s:%d speaks of a weight: %s", e.Name(), i+1, strings.TrimSpace(line))
			}
		}
	}
}
