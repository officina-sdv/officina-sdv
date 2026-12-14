// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/lockcheck"
)

// Argo CD renders the GitOps charts from Git, and its repository server may
// reach only the Git host, so every chart dependency is committed: the locked
// archive charts/<name>-<version>.tgz of each dependency in Chart.yaml, in
// Git, with the SHA-256 of its lock entry, and no other archive.
func TestChartDependenciesAreCommittedAndLocked(t *testing.T) {
	findings, err := lockcheck.CheckChartDependencies("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		t.Errorf("%s: %s", f.Rule, f.Message)
	}
	data, err := os.ReadFile("../../.gitignore")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "/charts/platform/*/charts/") {
		t.Error(".gitignore still ignores the charts' dependency archives")
	}
}

func gitRun(t *testing.T, dir string, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...) //nolint:gosec // the test's own commands
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

// depFixture is a Git checkout with one chart that depends on dep 1.2.3
// from repository; manifest, when set, is the committed OCI manifest.
type depFixture struct {
	repository string
	archive    []byte
	digest     string
	track      bool
	manifest   []byte
}

func depRepo(t *testing.T, archive []byte, digest string, track bool) string {
	t.Helper()
	return depFixture{"https://charts.example.org", archive, digest, track, nil}.repo(t)
}

func (f depFixture) repo(t *testing.T) string {
	t.Helper()
	archive, digest, track := f.archive, f.digest, f.track
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	root := t.TempDir()
	write := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("charts/officina-sdv/components.lock.yaml", "apiVersion: bootloader.officina-sdv.github.io/v1alpha1\nkind: ComponentLock\ncomponents:\n"+
		"  - name: dep\n    kind: chart\n    version: 1.2.3\n    source: "+f.repository+"\n    chart: {name: dep, images: []}\n    licence: Apache-2.0\n    stage: gitops\n    digest: "+digest+"\n")
	write("charts/platform/app/Chart.yaml", "apiVersion: v2\nname: app\nversion: 0.1.0\ndependencies:\n  - name: dep\n    version: 1.2.3\n    repository: "+f.repository+"\n")
	if archive != nil {
		write("charts/platform/app/charts/dep-1.2.3.tgz", string(archive))
	}
	if f.manifest != nil {
		write("charts/officina-sdv/chart-manifests/dep-1.2.3.json", string(f.manifest))
	}
	gitRun(t, root, "git", "init", "-q")
	gitRun(t, root, "git", "add", "charts/officina-sdv", "charts/platform/app/Chart.yaml")
	if track && archive != nil {
		gitRun(t, root, "git", "add", "charts/platform/app/charts/dep-1.2.3.tgz")
	}
	gitRun(t, root, "git", "commit", "-q", "-m", "c")
	return root
}

// A dependency archive that is missing, not in Git, or not the locked one is
// a finding; the committed locked archive is not.
func TestChartDependencyFindings(t *testing.T) {
	archive := []byte("locked archive")
	sum := sha256.Sum256(archive)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	for name, c := range map[string]struct {
		archive []byte
		digest  string
		track   bool
		want    string
	}{
		"committed and locked": {archive, digest, true, ""},
		"missing":              {nil, digest, false, "dep-1.2.3.tgz is missing"},
		"not in Git":           {archive, digest, false, "not in Git"},
		"other archive":        {[]byte("changed"), digest, true, "does not match the lock"},
	} {
		t.Run(name, func(t *testing.T) {
			root := depRepo(t, c.archive, c.digest, c.track)
			findings, err := lockcheck.CheckChartDependencies(root)
			if err != nil {
				t.Fatal(err)
			}
			var msgs []string
			for _, f := range findings {
				msgs = append(msgs, f.Message)
			}
			all := strings.Join(msgs, "\n")
			if c.want == "" && len(findings) != 0 {
				t.Errorf("findings %v, want none", msgs)
			}
			if c.want != "" && !strings.Contains(all, c.want) {
				t.Errorf("findings %v, want one naming %q", msgs, c.want)
			}
		})
	}
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// The lock records an OCI chart by its manifest digest: the committed
// manifest has that SHA-256 and names the archive's SHA-256 in its Helm
// chart layer, so the archive is checked without the registry.
func TestOCIChartDependencyFindings(t *testing.T) {
	archive := []byte("locked oci archive")
	manifestFor := func(layer string) []byte {
		return []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",` +
			`"config":{"mediaType":"application/vnd.cncf.helm.config.v1+json","digest":"sha256:` + strings.Repeat("1", 64) + `","size":2},` +
			`"layers":[{"mediaType":"application/vnd.cncf.helm.chart.content.v1.tar+gzip","digest":"` + layer + `","size":18}]}`)
	}
	manifest := manifestFor(sha(archive))
	other := manifestFor(sha([]byte("other")))
	const repo = "oci://registry.example.org/charts"
	for name, c := range map[string]struct {
		f    depFixture
		want string
	}{
		"committed and locked":  {depFixture{repo, archive, sha(manifest), true, manifest}, ""},
		"no manifest":           {depFixture{repo, archive, sha(manifest), true, nil}, "chart-manifests/dep-1.2.3.json is missing"},
		"manifest not locked":   {depFixture{repo, archive, sha(manifest), true, other}, "manifest"},
		"archive not in layer":  {depFixture{repo, []byte("changed"), sha(manifest), true, manifest}, "does not match the lock"},
		"archive not committed": {depFixture{repo, archive, sha(manifest), false, manifest}, "not in Git"},
	} {
		t.Run(name, func(t *testing.T) {
			findings, err := lockcheck.CheckChartDependencies(c.f.repo(t))
			if err != nil {
				t.Fatal(err)
			}
			var msgs []string
			for _, f := range findings {
				msgs = append(msgs, f.Message)
			}
			if c.want == "" && len(findings) != 0 {
				t.Errorf("findings %v, want none", msgs)
			}
			if c.want != "" && !strings.Contains(strings.Join(msgs, "\n"), c.want) {
				t.Errorf("findings %v, want one naming %q", msgs, c.want)
			}
		})
	}
}
