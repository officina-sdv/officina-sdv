// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/lockcheck"
)

const exceptionsData = "../testdata/exceptions"

// exceptionsToday is the fixed date the fixtures are written for.
var exceptionsToday = time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC)

func exceptionsFixture(parts ...string) string {
	return filepath.Join(append([]string{exceptionsData}, parts...)...)
}

// requireFinding fails unless one finding mentions every word.
func requireFinding(t *testing.T, findings []lockcheck.ExceptionsFinding, words ...string) {
	t.Helper()
	if len(findings) == 0 {
		t.Fatalf("no finding, want one mentioning %q", words)
	}
	for _, f := range findings {
		text := f.String()
		ok := true
		for _, w := range words {
			if !strings.Contains(text, w) {
				ok = false
			}
		}
		if ok {
			return
		}
	}
	t.Fatalf("no finding mentions %q; findings: %v", words, findings)
}

func TestExceptionsBootstrapValid(t *testing.T) {
	findings, err := lockcheck.BootstrapCheck(exceptionsFixture("bootstrap", "valid.yaml"), exceptionsFixture("lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("valid bootstrap list refused: %v", findings)
	}
}

func TestExceptionsBootstrapInvalid(t *testing.T) {
	cases := map[string][]string{
		"wildcard-namespace":             {"namespace"},
		"image-with-tag":                 {"images"},
		"short-reason":                   {"reason"},
		"component-not-in-lock":          {"legacy-dashboard", "lock"},
		"lock-flag-without-entry":        {"openbao", "bootstrapException"},
		"restricted-level":               {"level"},
		"missing-placement":              {"placement"},
		"shared-without-successor":       {"successor"},
		"dedicated-without-pool":         {"nodePool"},
		"node-level-outside-kube-system": {"kube-system"},
		"node-level-not-daemonset":       {"DaemonSet"},
		"missing-pods-matcher":           {"pods"},
		"namespace-level-placement":      {"placement"},
		"unknown-pool":                   {"successor"},
		// A pinned image is exactly the image the lock pins for the component.
		"pinned-image-other-digest":      {"signature[openbao]", "quay.io/openbao/openbao@sha256:0000", "lock"},
		"pinned-image-other-repository":  {"signature[openbao]", "quay.io/example/openbao@sha256:5a5a", "lock"},
		"pinned-image-by-tag":            {"pinnedImages"},
		"pinned-image-with-repositories": {"signature/0"},
		"no-images":                      {"signature/0"},
	}
	for name, words := range cases {
		t.Run(name, func(t *testing.T) {
			findings, err := lockcheck.BootstrapCheck(exceptionsFixture("bootstrap", name+".yaml"), exceptionsFixture("lock.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			requireFinding(t, findings, words...)
		})
	}
}

func TestExceptionsBootstrapFlagWithoutLockFlag(t *testing.T) {
	// The list names cilium, which the lock does not mark as an exception.
	dir := t.TempDir()
	list := `apiVersion: platform.officina-sdv.github.io/v1alpha1
kind: BootstrapExceptionList
signature:
  - component: cilium
    namespace: kube-system
    images: [quay.io/cilium/cilium]
    reason: Listed without the matching lock flag
podSecurity: []
`
	p := filepath.Join(dir, "bootstrap-exceptions.yaml")
	if err := os.WriteFile(p, []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := lockcheck.BootstrapCheck(p, exceptionsFixture("lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	requireFinding(t, findings, "cilium", "bootstrapException")
}

func TestExceptionsVulnerabilityValid(t *testing.T) {
	findings, err := lockcheck.VulnerabilityCheck(exceptionsFixture("vulnerability", "valid.yaml"), exceptionsFixture("lock.yaml"), exceptionsToday)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("valid vulnerability exceptions refused: %v", findings)
	}
}

func TestExceptionsVulnerabilityInvalid(t *testing.T) {
	cases := map[string][]string{
		"expired":             {"CVE-2026-12345", "expired"},
		"expiry-over-90-days": {"CVE-2026-12345", "90 days"},
		"bad-id":              {"vulnerability"},
		"short-reason":        {"reason"},
	}
	for name, words := range cases {
		t.Run(name, func(t *testing.T) {
			findings, err := lockcheck.VulnerabilityCheck(exceptionsFixture("vulnerability", name+".yaml"), exceptionsFixture("lock.yaml"), exceptionsToday)
			if err != nil {
				t.Fatal(err)
			}
			requireFinding(t, findings, words...)
		})
	}
}

func TestExceptionsVulnerabilityExpiryIsRelativeToToday(t *testing.T) {
	p := exceptionsFixture("vulnerability", "valid.yaml")
	// The first entry expires on 2026-12-15: on 2026-12-16 it has expired.
	findings, err := lockcheck.VulnerabilityCheck(p, exceptionsFixture("lock.yaml"), time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	requireFinding(t, findings, "CVE-2026-12345", "expired")
	// It is still valid on its expiry date.
	findings, err = lockcheck.VulnerabilityCheck(p, exceptionsFixture("lock.yaml"), time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("entry refused on its expiry date: %v", findings)
	}
}

func TestExceptionsVulnerabilityComponentNotInLock(t *testing.T) {
	dir := t.TempDir()
	doc := `apiVersion: platform.officina-sdv.github.io/v1alpha1
kind: VulnerabilityExceptions
exceptions:
  - vulnerability: CVE-2026-54321
    components: [legacy-dashboard]
    reason: Names a component that is not pinned in the lock
    expires: "2026-11-30"
    approver: Officina SDV maintainers
`
	p := filepath.Join(dir, "vulnerability-exceptions.yaml")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := lockcheck.VulnerabilityCheck(p, exceptionsFixture("lock.yaml"), exceptionsToday)
	if err != nil {
		t.Fatal(err)
	}
	requireFinding(t, findings, "legacy-dashboard", "lock")
}

func TestExceptionsManagedSecretsValid(t *testing.T) {
	p := exceptionsFixture("managed-secrets", "valid.yaml")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	// The unseal key entry is held outside the secret store and has no path.
	if !strings.Contains(string(raw), "name: openbao-unseal-key\n    location:") {
		t.Fatal("fixture no longer holds openbao-unseal-key with a location and no path")
	}
	findings, err := lockcheck.ManagedSecretsCheck(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("valid managed-secrets inventory refused: %v", findings)
	}
}

func TestExceptionsManagedSecretsInvalid(t *testing.T) {
	cases := map[string][]string{
		"none-without-reason":              {"rgw-sts-key", "reason"},
		"rotatable-without-path":           {"sso-harbor", "path"},
		"rotatable-without-consumers":      {"argocd-server-key", "consumers"},
		"unknown-rotation":                 {"rotation"},
		"outside-openbao-without-location": {"keycloak-realm-keys", "location"},
	}
	for name, words := range cases {
		t.Run(name, func(t *testing.T) {
			findings, err := lockcheck.ManagedSecretsCheck(exceptionsFixture("managed-secrets", name+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			requireFinding(t, findings, words...)
		})
	}
}

// writeRepo lays out the four files of the check at their repository paths.
func writeRepo(t *testing.T, root string, skip ...string) {
	t.Helper()
	copyFile := func(src, dst string) {
		for _, s := range skip {
			if s == dst {
				return
			}
		}
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(root, filepath.FromSlash(dst))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	copyFile(exceptionsFixture("lock.yaml"), "charts/officina-sdv/components.lock.yaml")
	copyFile(exceptionsFixture("bootstrap", "valid.yaml"), "charts/officina-sdv/bootstrap-exceptions.yaml")
	copyFile(exceptionsFixture("managed-secrets", "valid.yaml"), "charts/platform/handshake/managed-secrets.yaml")
	// No dated entry, so the check's own date does not matter.
	vuln := filepath.Join(t.TempDir(), "vulnerability-exceptions.yaml")
	if err := os.WriteFile(vuln, []byte("apiVersion: platform.officina-sdv.github.io/v1alpha1\nkind: VulnerabilityExceptions\nexceptions: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	copyFile(vuln, "charts/officina-sdv/vulnerability-exceptions.yaml")
}

func TestExceptionsCheckOnRepository(t *testing.T) {
	c, ok := checks.Default.Lookup("ci.exceptions")
	if !ok {
		t.Fatal("ci.exceptions is not registered")
	}
	if c.Suite != checks.SuiteOffline {
		t.Fatalf("suite: got %s, want offline", c.Suite)
	}
	root := t.TempDir()
	writeRepo(t, root)
	r := checks.Execute(context.Background(), c, &checks.Env{RepoRoot: root})
	if r.Verdict != checks.Pass {
		t.Fatalf("verdict on a valid repository: got %s, observations %v", r.Verdict, r.Observations)
	}
}

func TestExceptionsCheckFailsOnInvalidFile(t *testing.T) {
	c, ok := checks.Default.Lookup("ci.exceptions")
	if !ok {
		t.Fatal("ci.exceptions is not registered")
	}
	root := t.TempDir()
	writeRepo(t, root, "charts/officina-sdv/bootstrap-exceptions.yaml")
	data, err := os.ReadFile(exceptionsFixture("bootstrap", "shared-without-successor.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "charts", "officina-sdv", "bootstrap-exceptions.yaml"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	r := checks.Execute(context.Background(), c, &checks.Env{RepoRoot: root})
	if r.Verdict != checks.Fail {
		t.Fatalf("verdict: got %s, want fail", r.Verdict)
	}
	if !strings.Contains(strings.Join(r.Observations, "\n"), "successor") {
		t.Fatalf("observations do not name the finding: %v", r.Observations)
	}
}

func TestExceptionsCheckFailsOnMissingFiles(t *testing.T) {
	c, ok := checks.Default.Lookup("ci.exceptions")
	if !ok {
		t.Fatal("ci.exceptions is not registered")
	}
	root := t.TempDir()
	writeRepo(t, root,
		"charts/officina-sdv/bootstrap-exceptions.yaml",
		"charts/officina-sdv/vulnerability-exceptions.yaml",
		"charts/platform/handshake/managed-secrets.yaml")
	r := checks.Execute(context.Background(), c, &checks.Env{RepoRoot: root})
	if r.Verdict != checks.Fail {
		t.Fatalf("verdict: got %s, want fail (missing files are a finding, not an error)", r.Verdict)
	}
	obs := strings.Join(r.Observations, "\n")
	for _, p := range []string{
		"charts/officina-sdv/bootstrap-exceptions.yaml",
		"charts/officina-sdv/vulnerability-exceptions.yaml",
		"charts/platform/handshake/managed-secrets.yaml",
	} {
		if !strings.Contains(obs, p) {
			t.Errorf("observations do not name the missing %s: %v", p, r.Observations)
		}
	}
}

func TestExceptionsCheckUsesInjectedDate(t *testing.T) {
	root := t.TempDir()
	writeRepo(t, root)
	in := lockcheck.ExceptionsInputFor(root, exceptionsToday)
	if !in.Today.Equal(exceptionsToday) {
		t.Fatalf("today: got %v", in.Today)
	}
	if in.Bootstrap != filepath.Join(root, "charts", "officina-sdv", "bootstrap-exceptions.yaml") {
		t.Fatalf("bootstrap path: got %s", in.Bootstrap)
	}
	findings, err := lockcheck.ExceptionsCheck(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("valid repository refused: %v", findings)
	}
	// The expired fixture is refused on the injected date.
	data, err := os.ReadFile(exceptionsFixture("vulnerability", "expired.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in.Vulnerability, data, 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err = lockcheck.ExceptionsCheck(in)
	if err != nil {
		t.Fatal(err)
	}
	requireFinding(t, findings, "expired")
}

// TestRepositorySecretStoreExceptionIsPinned checks the repository's own
// list: the secret store is exempt by exactly the image the lock pins, not by
// repository, and the list agrees with the lock.
func TestRepositorySecretStoreExceptionIsPinned(t *testing.T) {
	root := filepath.Join("..", "..")
	in := lockcheck.ExceptionsInputFor(root, exceptionsToday)
	findings, err := lockcheck.BootstrapCheck(in.Bootstrap, in.Lock)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("the repository's bootstrap exceptions are refused: %v", findings)
	}
	var list struct {
		Signature []struct {
			Component    string   `json:"component"`
			Namespace    string   `json:"namespace"`
			Images       []string `json:"images"`
			PinnedImages []string `json:"pinnedImages"`
		} `json:"signature"`
	}
	readYAML(t, in.Bootstrap, &list)
	var lock struct {
		Components []struct {
			Name   string `json:"name"`
			Source string `json:"source"`
			Digest string `json:"digest"`
		} `json:"components"`
	}
	readYAML(t, in.Lock, &lock)
	want := ""
	for _, c := range lock.Components {
		if c.Name == "openbao-image" {
			want = c.Source + "@" + c.Digest
		}
	}
	if want == "" {
		t.Fatal("the lock has no openbao-image")
	}
	found := false
	for _, s := range list.Signature {
		if s.Component != "openbao" {
			continue
		}
		found = true
		if s.Namespace != "openbao" {
			t.Errorf("the secret store's exception is for namespace %s", s.Namespace)
		}
		if len(s.Images) != 0 {
			t.Errorf("the secret store is exempt by repository %v: every image beside it would have to be one of them, and any digest would do", s.Images)
		}
		if len(s.PinnedImages) != 1 || s.PinnedImages[0] != want {
			t.Errorf("the secret store's pinned images are %v, want exactly [%s] (the lock)", s.PinnedImages, want)
		}
	}
	if !found {
		t.Error("no signature exception for the secret store")
	}
}

func readYAML(t *testing.T, path string, out any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, out); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}
