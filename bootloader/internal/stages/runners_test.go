// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/rest"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

func TestKubectlApplier(t *testing.T) {
	ctx := context.Background()
	bin, log := fakeTool(t, "kubectl", `cat > /dev/null
case "$*" in
  *" diff "*) if [ -n "$OFFICINA_DIFF_STDERR" ]; then echo "$OFFICINA_DIFF_STDERR" >&2; exit 2; fi
    echo "+  replicas: 2"; exit "${OFFICINA_DIFF_EXIT:-1}";;
esac
if [ -n "$OFFICINA_APPLY_FAIL" ]; then echo "conflict with another manager" >&2; exit 1; fi
echo applied`)
	k := stages.KubectlApplier{Kubectl: bin, Kubeconfig: "/run/officina/x/kubeconfig"}
	if err := k.ServerSideApply(ctx, []byte("kind: ConfigMap"), stages.FieldManager); err != nil {
		t.Fatal(err)
	}
	if l := readLog(t, log); !strings.Contains(l, "--kubeconfig /run/officina/x/kubeconfig apply --server-side --force-conflicts --field-manager=officina-bootloader -f -") {
		t.Errorf("apply arguments:\n%s", l)
	}
	t.Setenv("OFFICINA_APPLY_FAIL", "1")
	if err := k.ServerSideApply(ctx, nil, stages.FieldManager); err == nil || !strings.Contains(err.Error(), "conflict with another manager") {
		t.Errorf("failed apply: %v", err)
	}
	// Exit 1 of kubectl diff means differences, not an error.
	out, err := k.Diff(ctx, []byte("kind: ConfigMap"))
	if err != nil || !strings.Contains(string(out), "replicas: 2") {
		t.Errorf("diff: %s %v", out, err)
	}
	t.Setenv("OFFICINA_DIFF_EXIT", "0")
	if _, err := k.Diff(ctx, nil); err != nil {
		t.Errorf("no differences: %v", err)
	}
	t.Setenv("OFFICINA_DIFF_EXIT", "2")
	if _, err := k.Diff(ctx, nil); err == nil {
		t.Error("a failed diff passed")
	}
	// An upgrade that adds an add-on: its namespace or its kind does not
	// exist yet, so the server cannot compare; the add-on differs (all new).
	manifest := []byte("apiVersion: example.org/v1\nkind: Widget\nmetadata:\n  name: w\n  namespace: new-addon\n")
	for _, stderr := range []string{
		`Error from server (NotFound): namespaces "new-addon" not found`,
		`error: resource mapping not found for name: "w" namespace: "new-addon" from "STDIN": no matches for kind "Widget" in version "example.org/v1"` + "\nensure CRDs are installed first",
	} {
		t.Setenv("OFFICINA_DIFF_STDERR", stderr)
		out, err := k.Diff(ctx, manifest)
		if err != nil || !strings.Contains(string(out), "+kind: Widget") {
			t.Errorf("diff refused with %q: %s %v, want the add-on as new", stderr, out, err)
		}
	}
	// Any other refusal still stops the comparison.
	for _, stderr := range []string{
		`Error from server (Forbidden): widgets.example.org "w" is forbidden: User "x" cannot patch resource`,
		`Error from server (NotFound): configmaps "w" not found`,
		`error: the server doesn't have a resource type "widgets"`,
	} {
		t.Setenv("OFFICINA_DIFF_STDERR", stderr)
		if _, err := k.Diff(ctx, manifest); err == nil {
			t.Errorf("diff refused with %q passed", stderr)
		}
	}
	t.Setenv("OFFICINA_DIFF_STDERR", "")
	missing := stages.KubectlApplier{Kubectl: filepath.Join(t.TempDir(), "absent")}
	if err := missing.ServerSideApply(ctx, nil, stages.FieldManager); err == nil {
		t.Error("an absent kubectl passed")
	}
}

func TestAddonDifferWithAndWithoutCluster(t *testing.T) {
	ctx := context.Background()
	fresh, err := stages.AddonDiffer{Options: addonOptions(t, "")}.Diff(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fresh), "diff -u -N /tmp/LIVE/") || !strings.Contains(string(fresh), "+kind: Deployment") {
		t.Errorf("fresh-lab diff:\n%.400s", fresh)
	}
	var calls int
	live, err := stages.AddonDiffer{Options: addonOptions(t, ""), Live: func(_ context.Context, m []byte) ([]byte, error) {
		calls++
		return []byte("live\n"), nil
	}}.Diff(ctx)
	if err != nil || calls == 0 || strings.Count(string(live), "live\n") != calls {
		t.Errorf("live diff: %d calls, %v", calls, err)
	}
	if _, err := (stages.AddonDiffer{Options: addonOptions(t, ""), Live: func(context.Context, []byte) ([]byte, error) {
		return nil, errors.New("the API server does not answer")
	}}).Diff(ctx); err == nil {
		t.Error("a failed live diff passed")
	}
	if _, err := (stages.AddonDiffer{}).Diff(ctx); err == nil {
		t.Error("a diff without a lock passed")
	}
}

const failingTofu = `case "$1" in
  -chdir=*) shift;;
esac
case "$1" in
  apply) if [ -n "$OFFICINA_TOFU_FAIL" ]; then
      printf '%s\n' "╷" "│ Error: Kubernetes cluster unreachable" "│" "│   with helm_release.harbor," "╵" "╷" "│ Error: second failure" "│ detail" >&2
      exit 1
    fi
    echo applied;;
  *) echo "noise" >&2; echo "last line of the failure" >&2; exit 1;;
esac`

func TestTofuApply(t *testing.T) {
	ctx := context.Background()
	bin, log := fakeTool(t, "tofu", failingTofu)
	planFile := filepath.Join(t.TempDir(), "tofu-stage3-system.plan")
	r := stages.TofuRunner{Binary: bin, ModulesDir: "/usr/share/officina/bootloader/tofu", Kubeconfig: "/run/officina/x/kubeconfig"}
	if err := r.Apply(ctx, "stage2", planFile); err != nil {
		t.Fatal(err)
	}
	if err := r.ApplyEnv(ctx, "stage3", planFile, []string{stages.HarborDatabasePasswordEnv + "=from-the-secret"}); err != nil {
		t.Fatal(err)
	}
	l := readLog(t, log)
	for _, want := range []string{
		"-chdir=/usr/share/officina/bootloader/tofu/stage2-cluster-infra apply -input=false -no-color -auto-approve " + planFile,
		"-chdir=/usr/share/officina/bootloader/tofu/stage3-foundation apply",
		"KUBE_CONFIG_PATH=/run/officina/x/kubeconfig",
		"TF_DATA_DIR=" + filepath.Join(filepath.Dir(planFile), "tofu-data-stage3"),
		stages.HarborDatabasePasswordEnv + "=from-the-secret",
		"TF_IN_AUTOMATION=1",
	} {
		if !strings.Contains(l, want) {
			t.Errorf("tofu apply without %q:\n%s", want, l)
		}
	}
	t.Setenv("OFFICINA_TOFU_FAIL", "1")
	err := r.Apply(ctx, "stage2", planFile)
	if err == nil || !strings.Contains(err.Error(), "Error: Kubernetes cluster unreachable (helm_release.harbor); Error: second failure: detail") {
		t.Errorf("OpenTofu error summaries: %v", err)
	}
	if err := r.ApplyEnv(ctx, "stage9", planFile, nil); err == nil || !strings.Contains(err.Error(), "not part of this release") {
		t.Errorf("unknown stage: %v", err)
	}
	if err := (stages.TofuRunner{Binary: bin}).Apply(ctx, "stage2", planFile); err == nil || !strings.Contains(err.Error(), "cluster credential") {
		t.Errorf("apply without the cluster: %v", err)
	}
}

func TestTofuPlanTargetsWithFakeTool(t *testing.T) {
	ctx := context.Background()
	bin, log := fakeTool(t, "tofu", `case "$1" in -chdir=*) shift;; esac
case "$1" in
  init) echo initialised;;
  plan) [ -n "$OFFICINA_PLAN_FAIL" ] && { echo "Error: Invalid value" >&2; exit 1; }; echo planned;;
  show) echo '{"format_version": "1.2", "resource_changes": []}';;
esac`)
	modules := t.TempDir()
	dir := filepath.Join(modules, stages.Modules["stage3"])
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte("terraform {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	planDir := t.TempDir()
	r := stages.TofuRunner{Binary: bin, ModulesDir: modules, Kubeconfig: "/run/officina/x/kubeconfig"}
	out, err := r.PlanTargets(ctx, "stage3", filepath.Join(planDir, "p.plan"), map[string]any{"dns_zone": "lab1.example.org"},
		[]string{"helm_release.openbao"}, []string{stages.HarborDatabasePasswordEnv + "=x"})
	if err != nil || !strings.Contains(string(out), "resource_changes") {
		t.Fatalf("plan: %s %v", out, err)
	}
	l := readLog(t, log)
	if !strings.Contains(l, "-target=helm_release.openbao") || !strings.Contains(l, "-var-file="+filepath.Join(planDir, "p.plan.tfvars.json")) {
		t.Errorf("plan arguments:\n%s", l)
	}
	vars, err := os.ReadFile(filepath.Join(planDir, "p.plan.tfvars.json"))
	if err != nil || !strings.Contains(string(vars), "lab1.example.org") {
		t.Errorf("variable file: %s %v", vars, err)
	}
	// The ephemeral variable reaches the plan command and only it: init and
	// show run without it.
	if n := strings.Count(l, stages.HarborDatabasePasswordEnv+"=x"); n != 1 {
		t.Errorf("the ephemeral variable reached %d commands:\n%s", n, l)
	}
	t.Setenv("OFFICINA_PLAN_FAIL", "1")
	if _, err := r.PlanTargets(ctx, "stage3", filepath.Join(planDir, "q.plan"), nil, nil, nil); err == nil || !strings.Contains(err.Error(), "Error: Invalid value") {
		t.Errorf("failed plan: %v", err)
	}
}

func TestCertificateReadiness(t *testing.T) {
	ctx := context.Background()
	gvr := schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}
	cert := func(name, status string) *unstructured.Unstructured {
		u := &unstructured.Unstructured{}
		u.SetAPIVersion("cert-manager.io/v1")
		u.SetKind("Certificate")
		u.SetNamespace("officina-gateway")
		u.SetName(name)
		_ = unstructured.SetNestedSlice(u.Object, []any{map[string]any{"type": "Issuing", "status": "True"}, map[string]any{"type": "Ready", "status": status}}, "status", "conditions")
		return u
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{gvr: "CertificateList"},
		cert("wildcard", "True"), cert("pending", "False"))
	ready := stages.CertificateReadiness(dyn)
	for name, want := range map[string]bool{"wildcard": true, "pending": false, "absent": false} {
		got, err := ready(ctx, "officina-gateway", name)
		if err != nil || got != want {
			t.Errorf("%s: ready %v, %v", name, got, err)
		}
	}
}

// proxyServer is an API server that serves only the pod proxy of
// openbao/openbao-0 to the bearer token "run-token".
func proxyServer(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		const prefix = "/api/v1/namespaces/openbao/pods/http:openbao-0:8200/proxy"
		if r.Header.Get("Authorization") != "Bearer run-token" || !strings.HasPrefix(r.URL.Path, prefix) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch strings.TrimPrefix(r.URL.Path, prefix) {
		case "/v1/sys/init":
			_ = json.NewEncoder(w).Encode(map[string]any{"initialized": false}) //nolint:misspell // OpenBao's field name
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

func TestOpenBaoThroughThePodProxy(t *testing.T) {
	srv, seen := proxyServer(t)
	rc := &rest.Config{Host: srv.URL + "/", BearerToken: "run-token", TLSClientConfig: rest.TLSClientConfig{
		CAData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
	}}
	c, err := stages.OpenBaoPodClient(rc, "openbao-0")
	if err != nil {
		t.Fatal(err)
	}
	init, err := c.Initialised(context.Background())
	if err != nil || init {
		t.Fatalf("initialised %v %v (requests %v)", init, err, *seen)
	}
	if len(*seen) != 1 || (*seen)[0] != "GET /api/v1/namespaces/openbao/pods/http:openbao-0:8200/proxy/v1/sys/init Bearer run-token" {
		t.Errorf("requests %v", *seen)
	}
	// Another pod is not reachable through this client's path.
	other, err := stages.OpenBaoPodClient(rc, "openbao-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Initialised(context.Background()); err == nil {
		t.Error("openbao-1 answered on the proxy of openbao-0")
	}
	if _, err := stages.OpenBaoPodClient(&rest.Config{Host: srv.URL, TLSClientConfig: rest.TLSClientConfig{CAFile: "/absent/ca.crt"}}, "openbao-0"); err == nil {
		t.Error("a pod client was built with an unreadable CA")
	}
}

func TestRegistryNumbersAndLockError(t *testing.T) {
	reg, err := stages.NewRegistry(nopStage{n: 3}, nopStage{n: 1})
	if err != nil {
		t.Fatal(err)
	}
	if got := reg.Numbers(); len(got) != 2 || got[0] != 1 || got[1] != 3 {
		t.Errorf("numbers %v", got)
	}
	e := &stages.LockHeldError{}
	if e.Error() != stages.ErrRunLockHeld.Error() {
		t.Errorf("lock error %q", e.Error())
	}
	e.Holder = "01JBQ"
	if !strings.Contains(e.Error(), "(run 01JBQ)") {
		t.Errorf("lock error %q", e.Error())
	}
}
