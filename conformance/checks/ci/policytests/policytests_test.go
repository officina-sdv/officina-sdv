// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package policytests_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	yamlv3 "go.yaml.in/yaml/v3"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/ci/policytests"
)

const repoRoot = "../../../.."

// spec is the part of a Kyverno CLI test file that the test reads.
type spec struct {
	Policies  []string `yaml:"policies"`
	Resources []string `yaml:"resources"`
	Results   []struct {
		Policy    string   `yaml:"policy"`
		Kind      string   `yaml:"kind"`
		Resources []string `yaml:"resources"`
		Result    string   `yaml:"result"`
	} `yaml:"results"`
}

func readSpecs(t *testing.T) map[string]spec {
	t.Helper()
	out := map[string]spec{}
	dir := filepath.Join(repoRoot, policytests.SpecDir)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "kyverno-test.yaml" {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var s spec
		if err := yamlv3.Unmarshal(data, &s); err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, filepath.Dir(p))
		out[filepath.ToSlash(rel)] = s
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatalf("no kyverno-test.yaml under %s", policytests.SpecDir)
	}
	return out
}

// fixture is one policy fixture with the expectation stated in its header.
type fixture struct {
	rel      string // relative to the fixture directory, e.g. pods/image-by-tag.yaml
	kind     string
	resource string // "namespace/name" or "name"
	expected string // "pass" (allowed), "fail" (denied) or "" (namespaces)
}

func readFixtures(t *testing.T) []fixture {
	t.Helper()
	var out []fixture
	root := filepath.Join(repoRoot, policytests.FixtureDir)
	for _, sub := range []string{"pods", "rbac", "namespaces"} {
		entries, err := os.ReadDir(filepath.Join(root, sub))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			data, err := os.ReadFile(filepath.Join(root, sub, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			var obj struct {
				Kind     string `yaml:"kind"`
				Metadata struct {
					Name      string `yaml:"name"`
					Namespace string `yaml:"namespace"`
				} `yaml:"metadata"`
			}
			if err := yamlv3.Unmarshal(data, &obj); err != nil {
				t.Fatalf("%s/%s: %v", sub, e.Name(), err)
			}
			f := fixture{rel: sub + "/" + e.Name(), kind: obj.Kind, resource: obj.Metadata.Name}
			if obj.Metadata.Namespace != "" {
				f.resource = obj.Metadata.Namespace + "/" + obj.Metadata.Name
			}
			sc := bufio.NewScanner(bytes.NewReader(data))
			for sc.Scan() {
				line := strings.ToLower(sc.Text())
				switch {
				case strings.HasPrefix(line, "# expected: allowed"):
					f.expected = "pass"
				case strings.HasPrefix(line, "# expected: denied"):
					f.expected = "fail"
				}
			}
			out = append(out, f)
		}
	}
	return out
}

// TestSpecCoversFixtures checks that the admission test spec lists every
// policy fixture with the result stated in the fixture's header.
func TestSpecCoversFixtures(t *testing.T) {
	specs := readSpecs(t)
	for _, f := range readFixtures(t) {
		found := false
		for dir, s := range specs {
			want := path.Clean(path.Join(dir, "resources", f.rel))
			if dir != "." {
				want = path.Clean(path.Join(dir, "..", "resources", f.rel))
			}
			var listed bool
			for _, r := range s.Resources {
				if path.Clean(path.Join(dir, r)) == want {
					listed = true
				}
			}
			if !listed {
				continue
			}
			found = true
			if f.expected == "" {
				continue
			}
			var got []string
			for _, r := range s.Results {
				if r.Kind == f.kind && slices.Contains(r.Resources, f.resource) &&
					(r.Policy == "officina-platform-signature" || r.Policy == "officina-rbac-guard") {
					got = append(got, r.Result)
				}
			}
			// An allowed exception image is outside the signature policy (skip).
			if len(got) != 1 || (got[0] != f.expected && (f.expected != "pass" || got[0] != "skip")) {
				t.Errorf("%s (%s %s): spec %s results %v, want exactly [%s]", f.rel, f.kind, f.resource, dir, got, f.expected)
			}
		}
		if !found {
			t.Errorf("fixture %s is not a resource of any admission test spec", f.rel)
		}
	}
}

// recordingProxy refuses every proxied request and records the host, so that
// the test can prove that no tool contacts public Sigstore services.
type recordingProxy struct {
	mu    sync.Mutex
	hosts []string
}

func (p *recordingProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.hosts = append(p.hosts, r.Host)
	p.mu.Unlock()
	http.Error(w, "refused by the policy test", http.StatusForbidden)
}

func (p *recordingProxy) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.hosts...)
}

// requiredEnv is set to "required" by `make policy-tests`, which installs
// what TestAdmissionPolicies needs; there a missing prerequisite fails the
// test.
const requiredEnv = "OFFICINA_POLICY_TESTS"

// missingPrerequisites names what TestAdmissionPolicies needs and does not
// find: the tools of the component lock, a container tool for the pinned
// local OCI registry, and the stage 1 add-on manifests that
// `make policy-tests` renders.
func missingPrerequisites() []string {
	var missing []string
	for _, tool := range []string{"helm", "cosign", "kyverno"} {
		if _, err := exec.LookPath(tool); err != nil {
			missing = append(missing, tool+" is not on PATH")
		}
	}
	_, errDocker := exec.LookPath("docker")
	_, errPodman := exec.LookPath("podman")
	if errDocker != nil && errPodman != nil {
		missing = append(missing, "neither docker nor podman is on PATH")
	}
	if _, err := os.Stat(filepath.Join(repoRoot, ".tools", "addons", "rendered.yaml")); err != nil {
		missing = append(missing, "the stage 1 add-on manifests are not rendered")
	}
	return missing
}

// requirePrerequisites fails under `make policy-tests` when a prerequisite
// is missing. Anywhere else (`make unit`, a plain `go test`) it skips the
// test and says so: the check ci.policy-tests is where this test runs.
func requirePrerequisites(t *testing.T) {
	t.Helper()
	missing := missingPrerequisites()
	if len(missing) == 0 {
		return
	}
	what := strings.Join(missing, "; ")
	if os.Getenv(requiredEnv) == "required" {
		t.Fatalf("%s; install the tools from the component lock", what)
	}
	t.Skipf("not run here: %s. The check ci.policy-tests runs this test (make policy-tests)", what)
}

// documents decodes a multi-document YAML stream into maps.
func documents(t *testing.T, data []byte) []map[string]any {
	t.Helper()
	dec := yamlv3.NewDecoder(bytes.NewReader(data))
	var out []map[string]any
	for {
		var m map[string]any
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("rendered manifests: %v", err)
		}
		if m != nil {
			out = append(out, m)
		}
	}
}

func field(m map[string]any, keys ...string) any {
	var v any = m
	for _, k := range keys {
		mm, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = mm[k]
	}
	return v
}

func find(docs []map[string]any, kind, name string) map[string]any {
	for _, d := range docs {
		if d["kind"] == kind && field(d, "metadata", "name") == name {
			return d
		}
	}
	return nil
}

// TestAdmissionPolicies renders the admission chart with a throwaway key and
// the test exception list, signs the "signed" fixtures in the pinned local OCI
// registry with cosign and runs the Kyverno CLI on the test specs.
//
// It needs the tools of the component lock and the rendered add-on
// manifests, so it is part of `make policy-tests`; without them it is skipped
// with the reason.
func TestAdmissionPolicies(t *testing.T) {
	requirePrerequisites(t)
	proxy := &recordingProxy{}
	ps := httptest.NewServer(proxy)
	t.Cleanup(ps.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	out, err := policytests.Run(ctx, policytests.Options{
		RepoRoot: repoRoot,
		Env: []string{
			"HTTPS_PROXY=" + ps.URL, "HTTP_PROXY=" + ps.URL,
			"https_proxy=" + ps.URL, "http_proxy=" + ps.URL,
			"NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost",
		},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	// Every result of every spec matches its expectation.
	for _, r := range out.Results {
		if r.Got != r.Want {
			t.Errorf("%s on %s %s: got %s, want %s", r.Policy, r.Kind, r.Resource, r.Got, r.Want)
		}
	}
	// The cases the admission design depends on are all present.
	want := []policytests.Result{
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "officina-smoke/signed-hello", Want: "pass"},
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "local-path-storage/local-path-provisioner-0", Want: "skip"},
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "local-path-storage/helper-pod-create-pvc-x", Want: "pass"},
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "local-path-storage/helper-pod-create-pvc-y", Want: "fail"},
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "default/unsigned-tool", Want: "fail"},
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "officina-smoke/local-path-provisioner-elsewhere", Want: "fail"},
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "harbor/unlisted-sidecar", Want: "fail"},
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "officina-smoke/hello-by-tag", Want: "fail"},
		// The secret store's pinned image: skipped with a verified forwarder
		// beside it, nothing beside it exempt, no other digest, tag or namespace.
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "openbao/openbao-0", Want: "pass"},
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "openbao/openbao-alone", Want: "pass"},
		{Policy: "officina-platform-signature", Kind: "StatefulSet", Resource: "openbao/openbao", Want: "pass"},
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "openbao/openbao-unsigned-forwarder", Want: "fail"},
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "openbao/openbao-unsigned-init", Want: "fail"},
		{Policy: "officina-platform-signature", Kind: "StatefulSet", Resource: "openbao/openbao-unsigned-forwarder", Want: "fail"},
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "openbao/openbao-other-digest", Want: "fail"},
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "openbao/openbao-by-tag", Want: "fail"},
		{Policy: "officina-platform-signature", Kind: "Pod", Resource: "officina-smoke/openbao-elsewhere", Want: "fail"},
		{Policy: "officina-rbac-guard", Kind: "ClusterRoleBinding", Resource: "tool-cluster-admin", Want: "fail"},
		{Policy: "officina-rbac-guard", Kind: "RoleBinding", Resource: "officina-smoke/tool-cluster-admin", Want: "fail"},
		{Policy: "officina-rbac-guard", Kind: "ClusterRole", Resource: "tool-everything", Want: "fail"},
		{Policy: "officina-rbac-guard", Kind: "ClusterRole", Resource: "tool-read-pods", Want: "pass"},
		{Policy: "officina-rbac-guard", Kind: "ClusterRole", Resource: "tool-aggregated", Want: "pass"},
		{Policy: "officina-rbac-guard", Kind: "ClusterRole", Resource: "tool-aggregated-no-rules", Want: "pass"},
		{Policy: "officina-rbac-guard", Kind: "ClusterRole", Resource: "tool-aggregated-everything", Want: "fail"},
		{Policy: "officina-rbac-guard", Kind: "ClusterRoleBinding", Resource: "helm-kube-system-rke2-runtimeclasses", Want: "pass"},
		{Policy: "officina-rbac-guard", Kind: "ClusterRoleBinding", Resource: "rke2-runtimeclasses-second", Want: "fail"},
		{Policy: "officina-namespace-defaults", Kind: "Namespace", Resource: "default", Want: "pass"},
		{Policy: "officina-namespace-defaults", Kind: "Namespace", Resource: "team-sandbox", Want: "pass"},
		{Policy: "officina-namespace-defaults", Kind: "Namespace", Resource: "harbor", Want: "skip"},
	}
	for _, w := range want {
		found := false
		for _, r := range out.Results {
			if r.Policy == w.Policy && r.Kind == w.Kind && r.Resource == w.Resource && r.Want == w.Want {
				found = true
			}
		}
		if !found {
			t.Errorf("no result for %s on %s %s (want %s)", w.Policy, w.Kind, w.Resource, w.Want)
		}
	}
	// The two variants of the RKE2 binding name are both denied.
	denied := 0
	for _, r := range out.Results {
		if r.Policy == "officina-rbac-guard" && r.Resource == "helm-kube-system-rke2-runtimeclasses" && r.Want == "fail" {
			denied++
		}
	}
	if denied != 2 {
		t.Errorf("the RKE2 binding with another and with an additional subject: %d denied results, want 2", denied)
	}

	// The rendered policies have the settings the design relies on.
	docs := documents(t, out.Rendered)
	sig := find(docs, "ImageValidatingPolicy", "officina-platform-signature")
	if sig == nil {
		t.Fatal("rendered chart has no ImageValidatingPolicy officina-platform-signature")
	}
	if field(sig, "spec", "failurePolicy") != "Fail" {
		t.Errorf("signature policy failurePolicy = %v, want Fail", field(sig, "spec", "failurePolicy"))
	}
	if a, _ := field(sig, "spec", "validationActions").([]any); len(a) != 1 || a[0] != "Deny" {
		t.Errorf("signature policy validationActions = %v, want [Deny]", a)
	}
	// The key is a YAML string inside the policy, so compare it parsed.
	attestors, _ := field(sig, "spec", "attestors").([]any)
	var keyData string
	if len(attestors) > 0 {
		if a, ok := attestors[0].(map[string]any); ok {
			keyData, _ = field(a, "cosign", "key", "data").(string)
		}
	}
	if strings.TrimSpace(keyData) != string(bytes.TrimSpace(out.PublicKey)) {
		t.Error("the rendered signature policy does not carry the throwaway public key")
	}
	// The pinned image is an exception of its own: no exclusion of whole
	// pods of its namespace, and the policy does not select every image.
	conditions, _ := field(sig, "spec", "matchConditions").([]any)
	for _, c := range conditions {
		if m, ok := c.(map[string]any); ok && strings.Contains(m["name"].(string), "openbao") {
			t.Errorf("the signature policy excludes pods of the secret store's namespace as a whole: %v", m["name"])
		}
	}
	refs, _ := field(sig, "spec", "matchImageReferences").([]any)
	if len(refs) != 1 || field(refs[0].(map[string]any), "expression") == nil {
		t.Errorf("signature policy matchImageReferences = %v, want one expression that leaves out the pinned image", refs)
	}
	if strings.Contains(string(out.Rendered), "sigstore.dev") {
		t.Error("the rendered policies reference public Sigstore services")
	}
	if find(docs, "ValidatingPolicy", "officina-rbac-guard") == nil {
		t.Error("rendered chart has no ValidatingPolicy officina-rbac-guard")
	}
	gen := find(docs, "GeneratingPolicy", "officina-namespace-defaults")
	if gen == nil {
		t.Fatal("rendered chart has no GeneratingPolicy officina-namespace-defaults")
	}
	if field(gen, "spec", "evaluation", "generateExisting", "enabled") != true {
		t.Error("GeneratingPolicy officina-namespace-defaults does not set generateExisting")
	}

	// No tool contacted public Sigstore services.
	for _, h := range proxy.seen() {
		if strings.HasSuffix(strings.Split(h, ":")[0], "sigstore.dev") {
			t.Errorf("request to %s", h)
		}
	}

	// The rendered stage 1 add-on manifests pass the add-on rules.
	if len(out.AddonFindings) != 0 {
		t.Errorf("stage 1 add-on manifests: %v", out.AddonFindings)
	}
}

// pinnedPattern reads the regular expressions with which the signature policy
// recognises a pinned image.
var pinnedPattern = regexp.MustCompile(`\.matches\(r'([^']+)'\)`)

// TestRepositoryExceptionListPinsTheSecretStoreImage renders the admission
// chart with the repository's own exception list and checks which image
// references the signature policy leaves out: the secret store's image at the
// digest of the lock, with or without a tag, and nothing else.
func TestRepositoryExceptionListPinsTheSecretStoreImage(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Fatalf("helm is not on PATH; install it from the component lock: %v", err)
	}
	var exceptions map[string]any
	data, err := os.ReadFile(filepath.Join(repoRoot, "charts", "officina-sdv", "bootstrap-exceptions.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := yamlv3.Unmarshal(data, &exceptions); err != nil {
		t.Fatal(err)
	}
	values, err := yamlv3.Marshal(map[string]any{
		"platform":            map[string]any{"signingPublicKey": "key", "mirror": "harbor.lab.example/officina-mirror"},
		"bootstrapExceptions": exceptions,
	})
	if err != nil {
		t.Fatal(err)
	}
	vf := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(vf, values, 0o600); err != nil {
		t.Fatal(err)
	}
	rendered, err := exec.Command("helm", "template", "officina-admission", filepath.Join(repoRoot, policytests.AdmissionChart),
		"--namespace", "kyverno", "--show-only", "templates/policies.yaml", "-f", vf).Output()
	if err != nil {
		t.Fatalf("render the admission chart: %v", err)
	}
	sig := find(documents(t, rendered), "ImageValidatingPolicy", "officina-platform-signature")
	if sig == nil {
		t.Fatal("rendered chart has no ImageValidatingPolicy officina-platform-signature")
	}

	var lock struct {
		Components []struct {
			Name    string `yaml:"name"`
			Version string `yaml:"version"`
			Source  string `yaml:"source"`
			Digest  string `yaml:"digest"`
		} `yaml:"components"`
	}
	data, err = os.ReadFile(filepath.Join(repoRoot, "charts", "officina-sdv", "components.lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := yamlv3.Unmarshal(data, &lock); err != nil {
		t.Fatal(err)
	}
	var source, version, digest string
	for _, c := range lock.Components {
		if c.Name == "openbao-image" {
			source, version, digest = c.Source, c.Version, c.Digest
		}
	}
	if source == "" || digest == "" {
		t.Fatal("the lock has no openbao-image")
	}

	// The whole-pod exclusions are those of the entries by repository only.
	conditions, _ := field(sig, "spec", "matchConditions").([]any)
	for _, c := range conditions {
		if m, ok := c.(map[string]any); ok && strings.Contains(m["name"].(string), "openbao") {
			t.Errorf("the signature policy excludes pods of the secret store's namespace as a whole: %v", m["name"])
		}
	}
	// The images the policy does not select.
	refs, _ := field(sig, "spec", "matchImageReferences").([]any)
	if len(refs) != 1 {
		t.Fatalf("matchImageReferences = %v, want one expression", refs)
	}
	expr, _ := field(refs[0].(map[string]any), "expression").(string)
	found := pinnedPattern.FindAllStringSubmatch(expr, -1)
	if len(found) != 1 || !strings.HasPrefix(strings.TrimSpace(expr), "!") {
		t.Fatalf("matchImageReferences expression %q: want the negation of exactly one pinned image", expr)
	}
	pinned, err := regexp.Compile(found[0][1])
	if err != nil {
		t.Fatalf("pinned image pattern %q: %v", found[0][1], err)
	}
	other := "sha256:" + strings.Repeat("0", 64)
	skipped := []string{
		source + "@" + digest,
		// The reference the secret store's release runs.
		source + ":" + version + "@" + digest,
	}
	verified := []string{
		source,
		source + ":" + version,
		source + ":latest",
		source + "@" + other,
		source + ":" + version + "@" + other,
		source + "@" + digest + "0",
		source + "@" + strings.TrimSuffix(digest, digest[len(digest)-1:]),
		"evil.example/" + source + "@" + digest,
		source + "-other@" + digest,
		source + "/other@" + digest,
		source + ":5000/other@" + digest,
		strings.Replace(source, ".", "x", 1) + "@" + digest,
		"harbor.lab.example/officina-mirror/openbao/openbao@" + digest,
		"harbor.lab.example/officina-mirror/fluent/fluent-bit@" + digest,
	}
	for _, ref := range skipped {
		if !pinned.MatchString(ref) {
			t.Errorf("%s is verified, want it left out as the pinned image", ref)
		}
	}
	for _, ref := range verified {
		if pinned.MatchString(ref) {
			t.Errorf("%s is left out of verification, want it verified", ref)
		}
	}
	// The pinned image is refused outside its namespace by a validation that
	// recognises it with the same pattern.
	guarded := false
	validations, _ := field(sig, "spec", "validations").([]any)
	for _, v := range validations {
		e, _ := field(v.(map[string]any), "expression").(string)
		if m := pinnedPattern.FindStringSubmatch(e); m != nil && m[1] == found[0][1] && strings.Contains(e, `request.namespace == "openbao"`) {
			guarded = true
		}
	}
	if !guarded {
		t.Error("no validation keeps the pinned image to namespace openbao")
	}
}

const (
	ciliumSecrets = `apiVersion: v1
kind: Namespace
metadata:
  name: cilium-secrets
  labels:
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: officina-default-deny
  namespace: cilium-secrets
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
`
	restrictedPod = `      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: main
          image: quay.io/example/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: [ALL]
`
	coreDNS = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: coredns
  namespace: kube-system
spec:
  template:
    spec:
` + restrictedPod
	metricsServer = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: metrics-server
  namespace: kube-system
spec:
  template:
    spec:
` + restrictedPod
	ownRoleBinding = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: coredns
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: coredns
subjects:
  - kind: ServiceAccount
    name: coredns
    namespace: kube-system
`
)

func TestAddonManifests(t *testing.T) {
	good := strings.Join([]string{ciliumSecrets, coreDNS, metricsServer, ownRoleBinding}, "---\n")
	cases := []struct {
		name, manifests, mention string
	}{
		{"good", good, ""},
		{"cluster-admin binding", good + "---\n" + strings.Replace(ownRoleBinding, "name: coredns\nsubjects", "name: cluster-admin\nsubjects", 1), "cluster-admin"},
		{"cilium-secrets without label", strings.Replace(good, "    pod-security.kubernetes.io/enforce: restricted\n", "", 1), "cilium-secrets"},
		{"cilium-secrets missing", strings.Join([]string{coreDNS, metricsServer}, "---\n"), "cilium-secrets"},
		{"cilium-secrets without default deny", strings.Replace(good, "policyTypes: [Ingress, Egress]", "policyTypes: [Ingress]", 1), "cilium-secrets"},
		{"coredns not restricted", strings.Join([]string{ciliumSecrets, strings.Replace(coreDNS, "runAsNonRoot: true", "runAsNonRoot: false", 1), metricsServer}, "---\n"), "coredns"},
		{"metrics-server privileged", strings.Join([]string{ciliumSecrets, coreDNS, strings.Replace(metricsServer, "allowPrivilegeEscalation: false", "privileged: true", 1)}, "---\n"), "metrics-server"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			findings := policytests.CheckAddonManifests([]byte(c.manifests))
			if c.mention == "" {
				if len(findings) != 0 {
					t.Fatalf("unexpected findings: %v", findings)
				}
				return
			}
			for _, f := range findings {
				if strings.Contains(f, c.mention) {
					return
				}
			}
			t.Fatalf("no finding names %s: %v", c.mention, findings)
		})
	}
}

func TestRegistered(t *testing.T) {
	c, ok := checks.Default.Lookup(policytests.Name)
	if !ok {
		t.Fatalf("%s is not registered", policytests.Name)
	}
	if policytests.Name != "ci.policy-tests" || c.Suite != checks.SuiteOffline {
		t.Errorf("check %s in suite %s", c.Name, c.Suite)
	}
}
