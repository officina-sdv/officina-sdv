// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// harness is a runner with a test registry of checks, a clean temporary
// checkout and a temporary state directory.
type harness struct {
	t        *testing.T
	app      *app
	repo     string
	head     string
	state    string
	ran      map[string]int
	verdicts map[string]checks.Verdict
	details  map[string]map[string]any
	options  map[string]map[string]string
	// labs and kubeconfigs are what the checks of the applicability tests saw.
	labs           []checks.Lab
	kubeconfigs    map[string]string
	kubeconfigData map[string][]byte
	out, err       bytes.Buffer
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	repo, head := tempRepo(t)
	exe := filepath.Join(t.TempDir(), "runner")
	if err := os.WriteFile(exe, []byte("runner binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, repo: repo, head: head, state: t.TempDir(),
		ran: map[string]int{}, verdicts: map[string]checks.Verdict{}, details: map[string]map[string]any{}, options: map[string]map[string]string{},
		kubeconfigs: map[string]string{}, kubeconfigData: map[string][]byte{}}
	reg := checks.NewRegistry()
	for _, c := range []struct {
		name  string
		suite checks.Suite
	}{
		{"ci.one", checks.SuiteOffline}, {"ci.two", checks.SuiteOffline}, {"ci.unit", checks.SuiteOffline},
		{"smoke.fake", checks.SuiteSmoke}, {"conf.fake", checks.SuiteConformance},
	} {
		name := c.name
		h.verdicts[name] = checks.Pass
		reg.MustRegister(checks.Check{Name: name, Suite: c.suite, Run: func(_ context.Context, env *checks.Env) (checks.Report, error) {
			h.ran[name]++
			h.options[name] = env.Options
			h.kubeconfigs[name] = env.Kube.Kubeconfig
			if h.verdicts[name] == checks.Error {
				return checks.Report{}, fmt.Errorf("target unreachable")
			}
			return checks.Report{Verdict: h.verdicts[name], Details: h.details[name]}, nil
		}})
	}
	h.app = &app{
		stdout:     &h.out,
		stderr:     &h.err,
		registry:   reg,
		repoRoot:   repo,
		buildInfo:  func() (*debug.BuildInfo, bool) { return fakeBuildInfo(head, false), true },
		executable: func() (string, error) { return exe, nil },
		getenv:     func(k string) string { return map[string]string{"HOME": t.TempDir(), "USER": "maintainer"}[k] },
		// The temporary checkout holds no profile files.
		profilesDir: "../../charts/officina-sdv/profiles",
	}
	return h
}

func (h *harness) run(args ...string) int {
	h.out.Reset()
	h.err.Reset()
	return h.app.Main(context.Background(), args)
}

func (h *harness) records() []*Record {
	h.t.Helper()
	var out []*Record
	entries, _ := os.ReadDir(h.state)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(h.state, e.Name()))
		if err != nil {
			h.t.Fatal(err)
		}
		var r Record
		if err := json.Unmarshal(data, &r); err != nil {
			h.t.Fatal(err)
		}
		if err := r.Validate(); err != nil {
			h.t.Fatalf("stored record invalid: %v", err)
		}
		out = append(out, &r)
	}
	return out
}

// labFile writes a lab file in the driver's format whose lab configuration
// pins git.revision (empty: no revision in the configuration).
func (h *harness) labFile(registryHost, revision string) string {
	h.t.Helper()
	dir := h.t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	cfgContent := "apiVersion: bootloader.officina-sdv.github.io/v1alpha1\nkind: LabConfig\nlab: {name: lab1, dnsZone: lab1.example.org}\n"
	if revision != "" {
		cfgContent += "git:\n  revision: " + revision + "\n"
	}
	if err := os.WriteFile(cfg, []byte(cfgContent), 0o600); err != nil {
		h.t.Fatal(err)
	}
	if registryHost == "" {
		registryHost = "registry.lab1.example.org:5000"
	}
	p := filepath.Join(dir, "lab.yaml")
	content := "name: lab1\ndnsZone: lab1.example.org\nconfig: " + cfg + "\nregistry: " + registryHost + "\n" +
		"access: {user: officina, sshPrivateKey: /run/secrets/officina/ssh-key, knownHosts: /etc/officina/known_hosts}\n" +
		"servers:\n" +
		"  - {name: node1, address: 192.0.2.11, vm: vm1}\n" +
		"  - {name: node2, address: 192.0.2.12, vm: vm2}\n" +
		"  - {name: node3, address: 192.0.2.13, vm: vm3}\n" +
		"snapshot: empty\n" +
		"power: {powerOff: [true], powerOn: [true], revertSnapshot: [true]}\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		h.t.Fatal(err)
	}
	return p
}

// s3AndSTS serves the object store and its token service on one endpoint, as
// the lab's object gateway does.
func s3AndSTS(s3 *fakeS3, access, secret string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			if r.Form.Get("Action") != "AssumeRoleWithWebIdentity" || !strings.HasSuffix(r.Form.Get("RoleArn"), "role/conformance-writer") {
				http.Error(w, "AccessDenied", http.StatusForbidden)
				return
			}
			fmt.Fprintf(w, `<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>`+
				`<AccessKeyId>%s</AccessKeyId><SecretAccessKey>%s</SecretAccessKey><SessionToken>ST</SessionToken>`+
				`<Expiration>2026-10-30T13:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`, access, secret)
			return
		}
		s3.ServeHTTP(w, r)
	})
}

func TestLocalOfflineRun(t *testing.T) {
	h := newHarness(t)
	if code := h.run("run", "--local", "--suite", "offline", "--state", h.state); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, h.out.String(), h.err.String())
	}
	recs := h.records()
	if len(recs) != 1 {
		t.Fatalf("records: got %d, want exactly one", len(recs))
	}
	r := recs[0]
	if r.Mode != ModeVerify || r.LabName != "" || r.Runner.Binary == nil || r.GitRevision != h.head || r.Verdict != "pass" {
		t.Fatalf("record: %+v", r)
	}
	if h.ran["ci.one"] != 1 || h.ran["ci.two"] != 1 || h.ran["ci.unit"] != 1 || h.ran["smoke.fake"] != 0 {
		t.Fatalf("checks run: %v", h.ran)
	}
	if !strings.Contains(h.out.String(), r.RunID) || !strings.Contains(h.out.String(), "conformance/local/") {
		t.Fatalf("output does not name the run and its key:\n%s", h.out.String())
	}
}

func TestFailingCheckFailsTheRun(t *testing.T) {
	h := newHarness(t)
	h.verdicts["ci.two"] = checks.Fail
	if code := h.run("run", "--local", "ci.one", "ci.two", "--state", h.state); code == 0 {
		t.Fatal("run with a failing check exited 0")
	}
	if recs := h.records(); len(recs) != 1 || recs[0].Verdict != "fail" {
		t.Fatalf("records: %+v", recs)
	}
	h2 := newHarness(t)
	h2.verdicts["ci.two"] = checks.Error
	if code := h2.run("run", "--local", "ci.two", "--state", h2.state); code == 0 {
		t.Fatal("run with an erroring check exited 0")
	}
}

func TestUnknownCheckRefused(t *testing.T) {
	h := newHarness(t)
	if code := h.run("run", "--local", "ci.missing", "--state", h.state); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if len(h.records()) != 0 {
		t.Fatal("record written for a refused run")
	}
}

func TestExpectRed(t *testing.T) {
	h := newHarness(t)
	h.verdicts["ci.one"] = checks.Fail
	h.verdicts["ci.two"] = checks.Error
	if code := h.run("run", "--local", "ci.one", "ci.two", "--expect-red", "--state", h.state); code != 0 {
		t.Fatalf("red run of failing checks: exit %d\n%s", code, h.err.String())
	}
	recs := h.records()
	if len(recs) != 1 || recs[0].Mode != ModeExpectRed || recs[0].Verdict != "pass" {
		t.Fatalf("record: %+v", recs)
	}

	h2 := newHarness(t)
	h2.verdicts["ci.one"] = checks.Fail
	if code := h2.run("run", "--local", "ci.one", "ci.two", "--expect-red", "--state", h2.state); code == 0 {
		t.Fatal("red run with a passing check exited 0")
	}
	if recs := h2.records(); len(recs) != 1 || recs[0].Verdict != "fail" {
		t.Fatalf("record: %+v", recs)
	}
}

func TestTestsNeedExpectRed(t *testing.T) {
	h := newHarness(t)
	if code := h.run("run", "--local", "ci.unit", "--tests", "a/b_test.go", "--state", h.state); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if h.ran["ci.unit"] != 0 || len(h.records()) != 0 {
		t.Fatal("check run or record written")
	}
}

func TestTestsRedRun(t *testing.T) {
	h := newHarness(t)
	h.verdicts["ci.unit"] = checks.Fail
	h.details["ci.unit"] = map[string]any{"tests": []any{
		map[string]any{"package": "p", "name": "TestA", "result": "fail"},
		map[string]any{"package": "p", "name": "TestB", "result": "build-error"},
	}}
	if code := h.run("run", "ci.unit", "--expect-red", "--local", "--tests", "x/a_test.go", "y/b_test.go", "--state", h.state); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.err.String())
	}
	if got := h.options["ci.unit"]["tests"]; got != "x/a_test.go\ny/b_test.go" {
		t.Fatalf("tests option: %q", got)
	}
	if h.options["ci.unit"]["expect-red"] != "true" {
		t.Fatal("expect-red option not passed")
	}

	// One passing named test makes the red run fail.
	h2 := newHarness(t)
	h2.verdicts["ci.unit"] = checks.Fail
	h2.details["ci.unit"] = map[string]any{"tests": []any{
		map[string]any{"package": "p", "name": "TestA", "result": "fail"},
		map[string]any{"package": "p", "name": "TestB", "result": "pass"},
	}}
	if code := h2.run("run", "ci.unit", "--expect-red", "--local", "--tests", "x/a_test.go", "--state", h2.state); code == 0 {
		t.Fatal("red run with a passing test exited 0")
	}
	if recs := h2.records(); len(recs) != 1 || recs[0].Verdict != "fail" {
		t.Fatalf("record: %+v", recs)
	}

	// No test found is not a red run.
	h3 := newHarness(t)
	h3.verdicts["ci.unit"] = checks.Fail
	if code := h3.run("run", "ci.unit", "--expect-red", "--local", "--tests", "x/a_test.go", "--state", h3.state); code == 0 {
		t.Fatal("red run without test results exited 0")
	}
}

func TestDirtyCheckoutRefusedBeforeAnyCheck(t *testing.T) {
	h := newHarness(t)
	if err := os.WriteFile(filepath.Join(h.repo, "new.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run("run", "--local", "--suite", "offline", "--state", h.state); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if len(h.ran) != 0 || len(h.records()) != 0 {
		t.Fatal("check run or record written from a dirty checkout")
	}
	if !strings.Contains(h.err.String(), "uncommitted") {
		t.Fatalf("message does not name the cause: %s", h.err.String())
	}
}

func pushDeployer(t *testing.T, host string, labels map[string]string) string {
	t.Helper()
	img, err := random.Image(256, 1)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Config
	c.Labels = labels
	img, err = mutate.Config(img, c)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := name.ParseReference(host + "/officina-sdv/officina-bootloader:skeleton")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return d.String()
}

func deployerLabels() map[string]string {
	return map[string]string{
		"org.opencontainers.image.revision":               strings.Repeat("a", 40),
		"io.github.officina-sdv.bootloader.binary-sha256": strings.Repeat("b", 64),
	}
}

func TestDeployerImageRequiredForLabChecks(t *testing.T) {
	h := newHarness(t)
	lab := h.labFile("", h.head)
	for _, args := range [][]string{
		{"run", "--lab", lab, "--suite", "smoke", "--state", h.state},
		{"run", "--lab", lab, "conf.fake", "--state", h.state},
	} {
		if code := h.run(args...); code != 2 {
			t.Fatalf("%v: exit %d, want 2", args, code)
		}
		if !strings.Contains(h.err.String(), "--deployer-image") {
			t.Fatalf("message does not name --deployer-image: %s", h.err.String())
		}
	}
	if len(h.ran) != 0 || len(h.records()) != 0 {
		t.Fatal("check run or record written")
	}
}

func TestDeployerImageResolved(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	digest := pushDeployer(t, host, deployerLabels())

	h := newHarness(t)
	lab := h.labFile(host, h.head)
	ref := "ghcr.io/officina-sdv/officina-bootloader@" + digest
	if code := h.run("run", "--lab", lab, "--suite", "smoke", "--deployer-image", ref, "--state", h.state); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.err.String())
	}
	recs := h.records()
	if len(recs) != 1 {
		t.Fatalf("records: %d", len(recs))
	}
	r := recs[0]
	if r.DeployerDigest != digest || r.LabName != "lab1" || r.LabProfile != "minimum" || r.LabTarget != "servers" {
		t.Fatalf("record: %+v", r)
	}
	if h.ran["smoke.fake"] != 1 {
		t.Fatal("smoke check not run")
	}

	// A tag reference, an unknown digest and missing labels are refused before any check.
	unlabelled := pushDeployer(t, host, map[string]string{"org.opencontainers.image.revision": strings.Repeat("a", 40)})
	for _, bad := range []string{
		"ghcr.io/officina-sdv/officina-bootloader:skeleton",
		"ghcr.io/officina-sdv/officina-bootloader@sha256:" + strings.Repeat("0", 64),
		"ghcr.io/officina-sdv/officina-bootloader@" + unlabelled,
	} {
		h2 := newHarness(t)
		lab2 := h2.labFile(host, h2.head)
		if code := h2.run("run", "--lab", lab2, "--suite", "smoke", "--deployer-image", bad, "--state", h2.state); code != 2 {
			t.Fatalf("%s: exit %d, want 2", bad, code)
		}
		if len(h2.ran) != 0 || len(h2.records()) != 0 {
			t.Fatalf("%s: check run or record written", bad)
		}
	}
}

func TestOfflineSuiteAtLabRevision(t *testing.T) {
	h := newHarness(t)
	lab := h.labFile("", h.head)
	if code := h.run("run", "--lab", lab, "--suite", "offline", "--state", h.state); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.err.String())
	}
	if h.ran["ci.one"] != 1 || h.ran["ci.two"] != 1 {
		t.Fatalf("offline checks: %v", h.ran)
	}
	if recs := h.records(); len(recs) != 1 || recs[0].LabName != "lab1" || recs[0].GitRevision != h.head {
		t.Fatalf("records: %+v", recs)
	}

	h2 := newHarness(t)
	other := h2.labFile("", strings.Repeat("e", 40))
	if code := h2.run("run", "--lab", other, "--suite", "offline", "--state", h2.state); code != 2 {
		t.Fatalf("exit %d, want 2 for a checkout at another revision", code)
	}
	if len(h2.ran) != 0 {
		t.Fatal("checks run at another revision")
	}

	// Without a revision in the lab configuration or a deployer image, the
	// lab's revision is unknown.
	h3 := newHarness(t)
	if code := h3.run("run", "--lab", h3.labFile("", ""), "--suite", "offline", "--state", h3.state); code != 2 {
		t.Fatalf("exit %d, want 2 without a lab revision", code)
	}
}

func TestDefaultStateDir(t *testing.T) {
	if got := defaultStateDir(func(k string) string { return map[string]string{"HOME": "/home/x"}[k] }); got != "/home/x/.local/state/officina-conformance" {
		t.Fatalf("default state dir: %s", got)
	}
}

func TestUploadPendingCommand(t *testing.T) {
	h := newHarness(t)
	if code := h.run("run", "--local", "ci.one", "--state", h.state); code != 0 {
		t.Fatalf("exit %d", code)
	}
	rec := h.records()[0]

	s3 := newFakeS3()
	s3.secrets["AK"] = "SK"
	s3.policies["AK"] = conformanceWriterPolicy(true)
	srv := httptest.NewServer(s3AndSTS(s3, "AK", "SK"))
	defer srv.Close()
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	lab := h.labFile("", h.head)
	if code := h.run("upload-pending", "--lab", lab, "--state", h.state, "--s3-endpoint", srv.URL, "--web-identity-token-file", token); code != 0 {
		t.Fatalf("upload-pending: exit %d\n%s", code, h.err.String())
	}
	key := objectKey("", rec.StartedAt, rec.RunID)
	if _, ok := s3.objects["officina-evidence/"+key]; !ok {
		t.Fatalf("record not uploaded; objects %v", s3.objects)
	}
	if !strings.Contains(h.out.String(), key) || !strings.Contains(h.out.String(), sha256Hex(s3.objects["officina-evidence/"+key])) {
		t.Fatalf("output does not name the key and its checksum:\n%s", h.out.String())
	}
	if len(h.records()) != 0 {
		t.Fatal("pending record kept after upload")
	}
}

func TestCheckCommand(t *testing.T) {
	h := newHarness(t)
	result := filepath.Join(t.TempDir(), "result.json")
	if code := h.run("check", "ci.one", "--result", result, "--range", "a..b", "--build-only", "--include-untracked", "--repo", h.repo); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.err.String())
	}
	o := h.options["ci.one"]
	if o["range"] != "a..b" || o["build-only"] != "true" || o["include-untracked"] != "true" {
		t.Fatalf("options: %v", o)
	}
	var one checks.Result
	data, _ := os.ReadFile(result)
	if err := json.Unmarshal(data, &one); err != nil || one.Name != "ci.one" {
		t.Fatalf("result file: %s (%v)", data, err)
	}
	h.verdicts["ci.two"] = checks.Fail
	if code := h.run("check", "ci.one", "ci.two", "--result", result, "--repo", h.repo); code == 0 {
		t.Fatal("check with a failing check exited 0")
	}
	var many []checks.Result
	data, _ = os.ReadFile(result)
	if err := json.Unmarshal(data, &many); err != nil || len(many) != 2 {
		t.Fatalf("result file: %s (%v)", data, err)
	}
	if len(h.records()) != 0 {
		t.Fatal("check wrote a record")
	}
	if code := h.run("check", "ci.missing", "--repo", h.repo); code != 2 {
		t.Fatalf("unknown check: exit %d, want 2", code)
	}
}
