// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	authv1 "k8s.io/api/authentication/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote/remotetest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const (
	s3RunID       = "01JBQ9S3W1R2NG3A4B5C6D7E8F"
	runToken      = "run-credential-token"
	saJWT         = "service-account-jwt"
	deployerToken = "deployer-openbao-token"
	signingPEM    = "-----BEGIN PUBLIC KEY-----\nplatform\n-----END PUBLIC KEY-----\n"
	podProxy      = "/api/v1/namespaces/openbao/pods/http:openbao-0:8200/proxy"
	repoLock      = "../../../charts/officina-sdv/components.lock.yaml"
)

// eventLog records the order of the external calls of stage 3.
type eventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *eventLog) add(e string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

func (l *eventLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.events)
}

// first returns the index of the first event with the prefix, or -1.
func (l *eventLog) first(prefix string) int {
	for i, e := range l.all() {
		if strings.HasPrefix(e, prefix) {
			return i
		}
	}
	return -1
}

// fakeAPIServer is the API server's pod proxy in front of a fake OpenBao.
type fakeAPIServer struct {
	t   *testing.T
	log *eventLog

	mu sync.Mutex
	// initialised and status answer sys/init.
	initialised bool
	initStatus  int
	// kv holds the KV paths written, with their data and custom metadata.
	kv       map[string]map[string]any
	meta     map[string]map[string]any
	notProxy []string
	badAuth  []string
	logins   []map[string]any
	// tokens are the X-Vault-Token of each KV request.
	tokens   []string
	kvReads  []string
	requests int
}

func newFakeAPIServer(t *testing.T, log *eventLog) (*fakeAPIServer, *httptest.Server) {
	f := &fakeAPIServer{t: t, log: log, initialised: true, kv: map[string]map[string]any{}, meta: map[string]map[string]any{}}
	// client-go reads the user's credentials only for a TLS server.
	srv := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeAPIServer) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	path, ok := strings.CutPrefix(r.URL.Path, podProxy)
	if !ok {
		f.notProxy = append(f.notProxy, r.Method+" "+r.URL.Path)
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+runToken {
		f.badAuth = append(f.badAuth, r.Method+" "+path+" "+r.Header.Get("Authorization"))
		f.t.Logf("request without the run's credential: %s %s", r.Method, path)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.log.add("openbao:" + r.Method + " " + path)
	notFound := func() {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors": []}`))
	}
	switch {
	case path == "/v1/sys/init" && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{"initialized": f.initialised}) //nolint:misspell // OpenBao's field name
	case path == "/v1/sys/init" && r.Method == http.MethodPost:
		status := f.initStatus
		if status == 0 {
			status = http.StatusInternalServerError
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"errors": ["init refused by the fake"]}`))
	case path == "/v1/auth/kubernetes/login":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.logins = append(f.logins, body)
		if body["role"] != "officina-bootloader" || body["jwt"] != saJWT {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": deployerToken}})
	case strings.HasPrefix(path, "/v1/kv/metadata/"):
		f.tokens = append(f.tokens, r.Header.Get("X-Vault-Token"))
		p := strings.TrimPrefix(path, "/v1/kv/metadata/")
		if r.Method == http.MethodGet {
			if _, ok := f.kv[p]; !ok {
				notFound()
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"current_version": 1, "versions": map[string]any{"1": map[string]any{}},
				"custom_metadata": f.meta[p]["custom_metadata"],
			}})
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		// The secret store's limits on custom metadata: 64 keys, keys of 128
		// bytes, values of 512 bytes.
		custom, _ := body["custom_metadata"].(map[string]any)
		bad := len(custom) > 64
		for k, v := range custom {
			s, isString := v.(string)
			bad = bad || !isString || len(k) > 128 || len(s) > 512
		}
		if bad {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.meta[p] = body
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(path, "/v1/kv/data/"):
		f.tokens = append(f.tokens, r.Header.Get("X-Vault-Token"))
		p := strings.TrimPrefix(path, "/v1/kv/data/")
		if r.Method == http.MethodGet {
			f.kvReads = append(f.kvReads, p)
			notFound()
			return
		}
		var body struct {
			Data    map[string]any `json:"data"`
			Options map[string]any `json:"options"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if _, exists := f.kv[p]; exists {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.kv[p] = body.Data
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"version": 1}})
	default:
		notFound()
	}
}

// fakeHarborAPI is Harbor's API v2.0 as the deployer configures it.
type fakeHarborAPI struct {
	log *eventLog

	mu sync.Mutex
	// unavailable answers that many requests with 503 (Harbor starting).
	unavailable int
	// adminPassword, when set, is the only password admin is accepted with.
	adminPassword string
	// acceptsLeft, when set, counts the requests the admin password is still
	// accepted for; then something else replaces it.
	acceptsLeft int
	// refuseNext answers that many requests with 401, whatever they carry.
	refuseNext int
	// failPath answers that API path with 500.
	failPath  string
	projects  map[string]map[string]any
	schedule  map[string]any
	allowlist []string
	robots    []map[string]any
	users     []string
	// refuseReader answers the creation of the smoke suite's registry
	// reader with 400.
	refuseReader bool
	robotSeq     int
}

// systemRobots returns the names of the system robots.
func (h *fakeHarborAPI) systemRobots() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, r := range h.robots {
		if r["level"] == "system" {
			out = append(out, r["name"].(string))
		}
	}
	return out
}

// pushRobots counts the run's push robots (project robots); the smoke
// suite's reader is a system robot.
func (h *fakeHarborAPI) pushRobots() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.robots {
		if r["level"] == "project" {
			n++
		}
	}
	return n
}

func newFakeHarborAPI(t *testing.T, log *eventLog) (*fakeHarborAPI, *httptest.Server) {
	h := &fakeHarborAPI{log: log, projects: map[string]map[string]any{}}
	srv := httptest.NewServer(http.HandlerFunc(h.serve))
	t.Cleanup(srv.Close)
	return h, srv
}

func (h *fakeHarborAPI) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	user, pass, _ := r.BasicAuth()
	h.users = append(h.users, user+":"+pass)
	h.log.add("harbor:" + r.Method + " " + r.URL.Path)
	if h.unavailable > 0 {
		h.unavailable--
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v2.0/")
	if h.refuseNext > 0 {
		h.refuseNext--
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if h.adminPassword != "" && (user != "admin" || pass != h.adminPassword) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if h.acceptsLeft > 0 {
		if h.acceptsLeft--; h.acceptsLeft == 0 {
			h.adminPassword = "replaced-by-a-scheduled-job-of-the-lab-0003"
		}
	}
	if h.failPath != "" && path == h.failPath {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	var body map[string]any
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	switch {
	case path == "users/current" && r.Method == http.MethodGet:
		_, _ = w.Write([]byte(`{"user_id":1,"username":"admin"}`))
	case path == "projects" && r.Method == http.MethodHead:
		if _, ok := h.projects[r.URL.Query().Get("project_name")]; !ok {
			w.WriteHeader(http.StatusNotFound)
		}
	case path == "projects" && r.Method == http.MethodPost:
		meta, _ := body["metadata"].(map[string]any)
		h.projects[body["project_name"].(string)] = meta
		w.WriteHeader(http.StatusCreated)
	case strings.HasPrefix(path, "projects/") && r.Method == http.MethodPut:
		meta, _ := body["metadata"].(map[string]any)
		h.projects[strings.TrimPrefix(path, "projects/")] = meta
	case path == "system/scanAll/schedule" && r.Method == http.MethodGet:
		if h.schedule == nil {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"schedule": h.schedule})
	case path == "system/scanAll/schedule":
		h.schedule, _ = body["schedule"].(map[string]any)
	case path == "system/CVEAllowlist" && r.Method == http.MethodPut:
		items, _ := body["items"].([]any)
		h.allowlist = []string{}
		for _, it := range items {
			h.allowlist = append(h.allowlist, it.(map[string]any)["cve_id"].(string))
		}
	case path == "robots" && r.Method == http.MethodPost:
		if h.refuseReader && body["level"] == "system" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		h.robotSeq++
		body["id"] = float64(h.robotSeq)
		h.robots = append(h.robots, body)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": h.robotSeq, "name": "robot$" + body["name"].(string), "secret": "robot-secret", "expires_at": time.Now().Add(24 * time.Hour).Unix(),
		})
	case path == "robots" && r.Method == http.MethodGet:
		// Without a level query Harbor lists the system robots.
		out := []map[string]any{}
		for _, rb := range h.robots {
			if rb["level"] == "system" {
				out = append(out, map[string]any{"id": rb["id"], "name": "robot$" + rb["name"].(string), "level": "system"})
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	case strings.HasPrefix(path, "robots/") && r.Method == http.MethodDelete:
		for i, rb := range h.robots {
			if fmt.Sprint(rb["id"]) == strings.TrimPrefix(path, "robots/") {
				h.robots = append(h.robots[:i], h.robots[i+1:]...)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	default:
		http.NotFound(w, r)
	}
}

// stage3Fixture is a lab after stages 1 and 2, with the fakes stage 3 talks to.
type stage3Fixture struct {
	t       *testing.T
	ctx     context.Context
	log     *eventLog
	cfg     *config.Config
	lock    *lock.Lock
	kube    *fake.Clientset
	dyn     *dynfake.FakeDynamicClient
	api     *fakeAPIServer
	harbor  *fakeHarborAPI
	harborS *httptest.Server
	sess    *session
	env     stage3Env
	caPEM   []byte
	stdout  bytes.Buffer
	stderr  bytes.Buffer

	promoted []mirror.Options
	promErr  error
	repoints []stages.RepointOptions
	scales   []int32
}

func newStage3Fixture(t *testing.T) *stage3Fixture {
	t.Helper()
	f := &stage3Fixture{t: t, ctx: context.Background(), log: &eventLog{}}
	data, err := os.ReadFile("../../../conformance/testdata/config/valid/lab.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if f.cfg, err = config.Load(data, config.Defaults{GitRevision: "0123456789abcdef0123456789abcdef01234567"}); err != nil {
		t.Fatal(err)
	}
	if f.lock, err = lock.Load(repoLock); err != nil {
		t.Fatal(err)
	}
	f.caPEM = testCAPEM(t)

	f.kube = fake.NewClientset(
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "openbao-0", Namespace: "openbao"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: openbao.HandoverConfigMap, Namespace: systemNS}, Data: map[string]string{"state": openbao.StateConfigured}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: openbao.SigningKeyConfigMap, Namespace: systemNS}, Data: map[string]string{openbao.SigningKeyField: signingPEM}},
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "officina-bootloader", Namespace: systemNS}},
		// The cluster CA every cluster publishes in each namespace.
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "kube-root-ca.crt", Namespace: "kube-system"}, Data: map[string]string{"ca.crt": "cluster CA\n"}},
	)
	f.kube.PrependReactor("create", "serviceaccounts", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() != "token" {
			return false, nil, nil
		}
		f.log.add("kube:token")
		tr := a.(k8stesting.CreateAction).GetObject().(*authv1.TokenRequest)
		if a.GetNamespace() != systemNS || tr.Spec.ExpirationSeconds == nil || *tr.Spec.ExpirationSeconds > 3600 {
			t.Errorf("token request in %q for %v s", a.GetNamespace(), tr.Spec.ExpirationSeconds)
		}
		tr.Status.Token = saJWT
		return true, tr, nil
	})
	f.kube.PrependReactor("update", "statefulsets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() != "scale" {
			return false, nil, nil
		}
		s := a.(k8stesting.UpdateAction).GetObject().(*autoscalingv1.Scale)
		f.scales = append(f.scales, s.Spec.Replicas)
		return true, s, nil
	})

	// No Application yet: a lab before GitOps.
	f.dyn = dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		argoApplications: "ApplicationList",
		{Group: "argoproj.io", Version: "v1alpha1", Resource: "workflows"}:     "WorkflowList",
		{Group: "argoproj.io", Version: "v1alpha1", Resource: "cronworkflows"}: "CronWorkflowList",
	})

	var apiSrv *httptest.Server
	f.api, apiSrv = newFakeAPIServer(t, f.log)
	f.harbor, f.harborS = newFakeHarborAPI(t, f.log)

	runRoot := t.TempDir()
	kubeconfig := writeKubeconfig(t, runRoot, apiSrv)
	creds := &clusterCredential{cfg: f.cfg, runID: s3RunID, kube: f.kube, cred: &identity.Credential{Kubeconfig: kubeconfig}}
	f.sess = &session{
		d: deps{
			stdout: &f.stdout, stderr: &f.stderr, stateDir: t.TempDir(), transport: &remotetest.Fake{},
			now:     func() time.Time { return time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC) },
			cluster: creds,
		},
		cfg: f.cfg, runID: s3RunID,
		run: audit.Run{ID: s3RunID, Operation: "apply", Target: f.cfg.Lab.Name},
	}
	f.env = stage3Env{
		runRoot:        runRoot,
		managedSecrets: filepath.Join(runRoot, "absent-managed-secrets.yaml"),
		vulnExceptions: filepath.Join(runRoot, "absent-vulnerability-exceptions.yaml"),
		addonsDir:      "../../addons",
		resolve: func(_ context.Context, host string) ([]net.IPAddr, error) {
			f.log.add("resolve:" + host)
			return []net.IPAddr{{IP: net.ParseIP("192.0.2.80")}}, nil
		},
		poller:          stages.Poller{Timeout: 300 * time.Millisecond, Interval: time.Millisecond},
		admissionPoller: stages.Poller{Timeout: 100 * time.Millisecond, Interval: time.Millisecond},
		dynamic:         func(context.Context) (dynamic.Interface, error) { return f.dyn, nil },
		promoteAll: func(_ context.Context, o mirror.Options) ([]mirror.Result, error) {
			f.log.add("promote")
			f.promoted = append(f.promoted, o)
			return nil, f.promErr
		},
		repoint: func(_ context.Context, o stages.RepointOptions) error {
			f.log.add("repoint")
			f.repoints = append(f.repoints, o)
			return nil
		},
		applier: noApplier{},
		shares:  noShares{},
	}
	return f
}

// writeKubeconfig writes the run's kubeconfig for a fake API server: a bearer
// token, as the run's client certificate stands for it.
func writeKubeconfig(t *testing.T, dir string, apiSrv *httptest.Server) string {
	t.Helper()
	kubeconfig := filepath.Join(dir, "kubeconfig")
	writeFile(t, kubeconfig, []byte(`apiVersion: v1
kind: Config
clusters:
- name: lab
  cluster:
    server: `+apiSrv.URL+`
    certificate-authority-data: `+base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: apiSrv.Certificate().Raw}))+`
users:
- name: run
  user:
    token: `+runToken+`
contexts:
- name: lab
  context:
    cluster: lab
    user: run
current-context: lab
`), 0o600)
	return kubeconfig
}

type noApplier struct{}

func (noApplier) ServerSideApply(context.Context, []byte, string) error { return nil }

type noShares struct{}

func (noShares) ReadShares(context.Context, openbao.ShareSet, int) ([]string, error) {
	return nil, errors.New("no terminal in the test")
}

func testCAPEM(t *testing.T) []byte {
	t.Helper()
	e := &labEnv{t: t, root: t.TempDir()}
	e.writeConfig()
	b, err := os.ReadFile(filepath.Join(e.root, "etc/officina/ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (f *stage3Fixture) readCA() ([]byte, []byte, error) {
	return f.caPEM, []byte("lab-ca-key"), nil
}

// wiring builds the stage-3 wiring and points its Harbor client at the fake.
func (f *stage3Fixture) wiring() (*stage3Wiring, stages.Stage3Options) {
	f.t.Helper()
	w, opts, err := newStage3Wiring(f.ctx, f.sess, f.lock, f.readCA, f.env)
	if err != nil {
		f.t.Fatal(err)
	}
	w.harbor.URL, w.harbor.HTTP = f.harborS.URL, f.harborS.Client()
	return w, opts
}

func TestStage3WiringOptionsFromTheCluster(t *testing.T) {
	f := newStage3Fixture(t)
	w, opts := f.wiring()
	if !opts.Signed || opts.SigningPublicKey != signingPEM {
		t.Errorf("an installed lab keeps its signed references: %+v", opts)
	}
	if !slices.Equal(opts.GitHostCIDRs, []string{"192.0.2.80/32"}) {
		t.Errorf("Git host CIDRs %v", opts.GitHostCIDRs)
	}
	if w.mirrorHost != "harbor.lab1.example.org" {
		t.Errorf("mirror host %q", w.mirrorHost)
	}
	ca, err := os.ReadFile(w.caFile)
	if err != nil || !bytes.Equal(ca, f.caPEM) {
		t.Errorf("lab CA file: %v", err)
	}
	if fi, err := os.Stat(w.caFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("lab CA file mode: %v %v", fi, err)
	}
	if w.runDir != filepath.Join(f.env.runRoot, s3RunID) {
		t.Errorf("run directory %q", w.runDir)
	}
	if w.harbor.RobotName != "officina-bootloader-"+strings.ToLower(s3RunID) {
		t.Errorf("robot name %q", w.harbor.RobotName)
	}

	// A fresh secret store: nothing is signed yet.
	if err := f.kube.CoreV1().ConfigMaps(systemNS).Delete(f.ctx, openbao.SigningKeyConfigMap, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, opts := f.wiring(); opts.Signed || opts.SigningPublicKey != "" {
		t.Errorf("first install: %+v", opts)
	}
}

func TestStage3WiringRefusesBadInputs(t *testing.T) {
	f := newStage3Fixture(t)
	if _, _, err := newStage3Wiring(f.ctx, f.sess, f.lock, func() ([]byte, []byte, error) {
		return nil, nil, errors.New("the CA key cannot be read")
	}, f.env); err == nil || !strings.Contains(err.Error(), "CA key") {
		t.Errorf("unreadable CA: %v", err)
	}
	if _, _, err := newStage3Wiring(f.ctx, f.sess, f.lock, func() ([]byte, []byte, error) {
		return []byte("not PEM"), nil, nil
	}, f.env); err == nil {
		t.Error("a CA that is not PEM passed")
	}
	env := f.env
	env.resolve = func(context.Context, string) ([]net.IPAddr, error) { return nil, errors.New("no such host") }
	if _, _, err := newStage3Wiring(f.ctx, f.sess, f.lock, f.readCA, env); err == nil || !strings.Contains(err.Error(), "Git host") {
		t.Errorf("unresolvable Git host: %v", err)
	}
	env = f.env
	writeFile(t, env.vulnExceptions, []byte("kind: [unclosed"), 0o600)
	if _, _, err := newStage3Wiring(f.ctx, f.sess, f.lock, f.readCA, env); err == nil {
		t.Error("an invalid vulnerability exception file passed")
	}
	f.sess.d.cluster.kube = nil
	f.sess.d.cluster.transport = &remotetest.Fake{}
	f.sess.d.cluster.transport.(*remotetest.Fake).On("", ".*", remote.Result{ExitCode: 1})
	if _, err := buildStage3(f.ctx, f.sess, f.lock, &stages.Stage2{}, f.readCA, f.env); !errors.Is(err, errNoCluster) {
		t.Errorf("no cluster: %v", err)
	}
}

func TestLazyStage3BuildsWhenItRuns(t *testing.T) {
	built := 0
	l := lazyStage3{build: func(context.Context) (*stages.Stage3, error) {
		built++
		return nil, errors.New("no cluster yet")
	}}
	if l.Number() != 3 || l.Name() != stages.Stage3Name || built != 0 {
		t.Fatalf("lazy stage %d %s built %d", l.Number(), l.Name(), built)
	}
	if err := l.Run(context.Background(), &stages.RunContext{}); err == nil || built != 1 {
		t.Errorf("run: %v, built %d", err, built)
	}
	f := newStage3Fixture(t)
	st := productionStage3(f.sess, f.lock, &stages.Stage2{}, f.readCA)
	if st.Number() != 3 {
		t.Errorf("production stage 3 is number %d", st.Number())
	}
	env := defaultStage3Env(f.sess)
	if env.runRoot != runRoot || env.managedSecrets != managedSecretsFile || env.vulnExceptions != vulnExceptionsFile ||
		env.promoteAll == nil || env.repoint == nil || env.applier == nil || env.shares == nil {
		t.Errorf("default environment %+v", env)
	}
}

func TestStage3WiringReachesOpenBaoThroughThePodProxy(t *testing.T) {
	f := newStage3Fixture(t)
	w, _ := f.wiring()
	if err := w.generateSecrets(f.ctx, f.kube); err != nil {
		t.Fatal(err)
	}
	pub, err := w.configureOpenBao(f.ctx, f.kube)
	if err != nil {
		t.Fatalf("configure OpenBao: %v\n%s", err, f.stderr.String())
	}
	if pub != signingPEM {
		t.Errorf("public key %q", pub)
	}
	if len(f.api.notProxy) > 0 || len(f.api.badAuth) > 0 {
		t.Errorf("requests outside the pod proxy %v, without the run's credential %v", f.api.notProxy, f.api.badAuth)
	}
	if len(f.api.logins) != 1 {
		t.Fatalf("Kubernetes auth logins %v", f.api.logins)
	}
	if w.deployerToken != deployerToken {
		t.Errorf("deployer token %q", w.deployerToken)
	}
	// The token request comes before the login, the login before any KV call.
	if tok, login, kv := f.log.first("kube:token"), f.log.first("openbao:POST /v1/auth/kubernetes/login"), f.log.first("openbao:GET /v1/kv/"); tok < 0 || tok > login || login > kv {
		t.Errorf("order token %d, login %d, KV %d: %v", tok, login, kv, f.log.all())
	}
	for _, tok := range f.api.tokens {
		if tok != deployerToken {
			t.Errorf("a KV request used token %q, not the deployer's own", tok)
		}
	}
	want := map[string]bool{}
	for _, s := range openbao.DefaultDeployerSecrets() {
		if slices.Contains(openbao.DeployerOwned, s.Name) {
			want[strings.TrimPrefix(s.Path, "kv/")] = true
		}
	}
	for p := range want {
		if _, ok := f.api.kv[p]; !ok {
			t.Errorf("managed secret %s not written", p)
		}
		custom, _ := f.api.meta[p]["custom_metadata"].(map[string]any)
		if custom["rotatedAt"] == nil {
			t.Errorf("managed secret %s without rotatedAt", p)
		}
	}
	if len(f.api.kvReads) > 0 {
		t.Errorf("the deployer read secret values %v", f.api.kvReads)
	}
	db := f.api.kv["officina/keycloak/db"]
	if a, _ := db["keycloak_a"].(string); len(a) != 32 || db["keycloak_a"] == db["keycloak_b"] {
		t.Errorf("identity provider database passwords %v", len(a))
	}
	for _, out := range []string{f.stdout.String(), f.stderr.String()} {
		for _, v := range f.api.kv {
			for _, s := range v {
				if str, _ := s.(string); len(str) > 8 && strings.Contains(out, str) {
					t.Error("a generated value appears in the output")
				}
			}
		}
	}

	// A second run finds every entry and writes nothing.
	written := len(f.api.kv)
	if _, err := w.configureOpenBao(f.ctx, f.kube); err != nil {
		t.Fatal(err)
	}
	if len(f.api.kv) != written || len(f.api.logins) != 2 {
		t.Errorf("second run: %d entries (was %d), %d logins", len(f.api.kv), written, len(f.api.logins))
	}
}

func TestStage3WiringUsesTheManagedSecretInventory(t *testing.T) {
	f := newStage3Fixture(t)
	f.env.managedSecrets = "../../../conformance/testdata/exceptions/managed-secrets/valid.yaml"
	w, _ := f.wiring()
	if err := w.generateSecrets(f.ctx, f.kube); err != nil {
		t.Fatal(err)
	}
	if _, err := w.configureOpenBao(f.ctx, f.kube); err != nil {
		t.Fatal(err)
	}
	inv, err := openbao.LoadManagedSecrets(f.env.managedSecrets)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range inv {
		if slices.Contains(openbao.DeployerOwned, s.Name) {
			if _, ok := f.api.kv[strings.TrimPrefix(s.Path, "kv/")]; !ok {
				t.Errorf("inventory entry %s (%s) not written", s.Name, s.Path)
			}
		}
	}

	f.env.managedSecrets = filepath.Join(t.TempDir(), "broken.yaml")
	writeFile(t, f.env.managedSecrets, []byte("kind: ManagedSecrets\nsecrets: [{name: x}]\n"), 0o600)
	w, _ = f.wiring()
	if _, err := w.configureOpenBao(f.ctx, f.kube); err == nil {
		t.Error("an invalid inventory passed")
	}
}

func TestStage3WiringOpenBaoFailures(t *testing.T) {
	t.Run("pod never runs", func(t *testing.T) {
		f := newStage3Fixture(t)
		pod, _ := f.kube.CoreV1().Pods("openbao").Get(f.ctx, "openbao-0", metav1.GetOptions{})
		pod.Status.Phase = corev1.PodPending
		if _, err := f.kube.CoreV1().Pods("openbao").UpdateStatus(f.ctx, pod, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		w, _ := f.wiring()
		if _, err := w.configureOpenBao(f.ctx, f.kube); err == nil || !strings.Contains(err.Error(), "openbao/openbao-0") {
			t.Errorf("pending pod: %v", err)
		}
		if f.api.requests != 0 {
			t.Errorf("%d OpenBao requests before the pod runs", f.api.requests)
		}
	})
	t.Run("generated Secrets missing", func(t *testing.T) {
		f := newStage3Fixture(t)
		w, _ := f.wiring()
		if _, err := w.configureOpenBao(f.ctx, f.kube); err == nil {
			t.Error("managed secrets were written without the generated Secrets")
		}
		if len(f.api.kv) != 0 {
			t.Errorf("written %v", f.api.kv)
		}
	})
	t.Run("login refused", func(t *testing.T) {
		f := newStage3Fixture(t)
		f.kube.PrependReactor("create", "serviceaccounts", func(a k8stesting.Action) (bool, runtime.Object, error) {
			tr := a.(k8stesting.CreateAction).GetObject().(*authv1.TokenRequest)
			tr.Status.Token = "another-account"
			return a.GetSubresource() == "token", tr, nil
		})
		w, _ := f.wiring()
		if err := w.generateSecrets(f.ctx, f.kube); err != nil {
			t.Fatal(err)
		}
		if _, err := w.configureOpenBao(f.ctx, f.kube); err == nil {
			t.Error("a refused login passed")
		}
		if len(f.api.kv) != 0 {
			t.Errorf("KV written without the deployer's token: %v", f.api.kv)
		}
	})
	t.Run("bad kubeconfig", func(t *testing.T) {
		f := newStage3Fixture(t)
		f.sess.d.cluster.cred.Kubeconfig = filepath.Join(t.TempDir(), "absent")
		w, _ := f.wiring()
		if _, err := w.configureOpenBao(f.ctx, f.kube); err == nil {
			t.Error("OpenBao reached without the run's kubeconfig")
		}
	})
	t.Run("re-initialisation resets the Raft claims and is audited", func(t *testing.T) {
		f := newStage3Fixture(t)
		cm, _ := f.kube.CoreV1().ConfigMaps(systemNS).Get(f.ctx, openbao.HandoverConfigMap, metav1.GetOptions{})
		cm.Data["state"] = "initialising"
		if _, err := f.kube.CoreV1().ConfigMaps(systemNS).Update(f.ctx, cm, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		w, _ := f.wiring()
		_, err := w.configureOpenBao(f.ctx, f.kube)
		if err == nil || !strings.Contains(err.Error(), "init refused") {
			t.Errorf("init after the reset: %v", err)
		}
		if !slices.Equal(f.scales, []int32{0, 3}) {
			t.Errorf("scales %v", f.scales)
		}
		if len(f.sess.events) != 1 {
			t.Fatalf("audit events %d", len(f.sess.events))
		}
		b, _ := json.Marshal(f.sess.events[0])
		if !strings.Contains(string(b), openbao.AuditReinit) {
			t.Errorf("audit event %s", b)
		}
	})
}

func TestStage3WiringConfiguresHarborAsAdmin(t *testing.T) {
	f := newStage3Fixture(t)
	w, _ := f.wiring()
	if err := w.configureHarbor(f.ctx); err == nil {
		t.Fatal("Harbor was configured without its admin password")
	}
	for _, u := range f.harbor.users {
		if u != ":" {
			t.Errorf("a request carried credentials %q before the Secret existed", u)
		}
	}
	if err := w.generateSecrets(f.ctx, f.kube); err != nil {
		t.Fatal(err)
	}
	pw, err := stages.HarborAdminPassword(f.ctx, f.kube)
	if err != nil {
		t.Fatal(err)
	}
	f.harbor.users = nil
	f.harbor.unavailable = 2 // Harbor is still starting
	if err := w.configureHarbor(f.ctx); err != nil {
		t.Fatal(err)
	}
	for _, u := range f.harbor.users {
		if u != "admin:"+pw {
			t.Fatalf("a request was not made as admin with the password of Secret harbor/harbor-admin")
		}
	}
	m := f.harbor.projects["officina-mirror"]
	if m["public"] != "true" || m["auto_scan"] != "true" || m["prevent_vul"] != "false" {
		t.Errorf("officina-mirror %v", m)
	}
	i := f.harbor.projects["officina-integration"]
	if i["public"] != "false" || i["auto_scan"] != "true" || i["prevent_vul"] != "true" || i["severity"] != "critical" {
		t.Errorf("officina-integration %v", i)
	}
	if f.harbor.schedule["cron"] != mirror.ScanAllSchedule {
		t.Errorf("scan-all schedule %v", f.harbor.schedule)
	}
	if f.harbor.allowlist == nil || len(f.harbor.allowlist) != 0 {
		t.Errorf("without exceptions the allowlist is empty: %v", f.harbor.allowlist)
	}
	if strings.Contains(f.stderr.String(), pw) || strings.Contains(f.stdout.String(), pw) {
		t.Error("the admin password was logged")
	}

	// A second run updates the projects in place and keeps the schedule.
	if err := w.configureHarbor(f.ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(f.harbor.projects); n != 2 {
		t.Errorf("%d projects", n)
	}
}

func TestStage3WiringHarborAllowlistFromTheExceptions(t *testing.T) {
	f := newStage3Fixture(t)
	f.env.vulnExceptions = filepath.Join(t.TempDir(), "vulnerability-exceptions.yaml")
	expires := time.Now().AddDate(0, 0, 30).Format("2006-01-02")
	writeFile(t, f.env.vulnExceptions, []byte(`# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
apiVersion: platform.officina-sdv.github.io/v1alpha1
kind: VulnerabilityExceptions
exceptions:
  - vulnerability: CVE-2021-36159
    components: [image-scan-fixture]
    reason: The image exists to be refused by the scan gate and is never deployed.
    expires: "`+expires+`"
    approver: maintainer@example.org
  - vulnerability: CVE-2099-0001
    components: [harbor-core]
    reason: Not reachable in the lab configuration; fixed in the next upstream release.
    expires: "`+expires+`"
    approver: maintainer@example.org
`), 0o600)
	w, _ := f.wiring()
	if err := w.generateSecrets(f.ctx, f.kube); err != nil {
		t.Fatal(err)
	}
	if err := w.configureHarbor(f.ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.harbor.allowlist, []string{"CVE-2099-0001"}) {
		t.Errorf("allowlist %v; the test-only fixture entry must be skipped", f.harbor.allowlist)
	}
}

func TestStage3WiringPromotesWithTheRunRobotAndCosign(t *testing.T) {
	f := newStage3Fixture(t)
	w, _ := f.wiring()
	w.deployerToken = deployerToken
	if err := w.generateSecrets(f.ctx, f.kube); err != nil {
		t.Fatal(err)
	}
	if err := w.promote(f.ctx); err != nil {
		t.Fatal(err)
	}
	if robot, promote := f.log.first("harbor:POST /api/v2.0/robots"), f.log.first("promote"); robot < 0 || robot > promote {
		t.Errorf("the run's robot account must exist before the promotion: %v", f.log.all())
	}
	if len(f.harbor.robots) == 0 || f.harbor.robots[0]["name"] != "officina-bootloader-"+strings.ToLower(s3RunID) || f.harbor.robots[0]["duration"] != float64(1) {
		t.Errorf("robot %v", f.harbor.robots)
	}
	if len(f.promoted) != 1 {
		t.Fatalf("promotions %d", len(f.promoted))
	}
	o := f.promoted[0]
	if o.Lock != f.lock || o.MirrorHost != "harbor.lab1.example.org" || o.Robot == nil || o.Robot.Secret != "robot-secret" || o.Transport == nil || o.Exceptions == nil {
		t.Errorf("promotion options %+v", o)
	}
	// Conformance images are mirrored only on a test lab.
	if o.Conformance != f.cfg.Conformance.Enabled {
		t.Errorf("promotion asks for conformance images %t on a lab with conformance.enabled %t", o.Conformance, f.cfg.Conformance.Enabled)
	}
	f.cfg.Conformance.Enabled = true
	f.promoted = nil
	if err := w.promote(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.promoted) != 1 || !f.promoted[0].Conformance {
		t.Errorf("a test lab does not mirror the conformance images: %+v", f.promoted)
	}
	f.cfg.Conformance.Enabled = false
	f.promoted = []mirror.Options{o}
	signer, ok := o.Signer.(mirror.CosignSigner)
	if !ok {
		t.Fatalf("signer %T", o.Signer)
	}
	if signer.OpenBaoAddr != "https://bao.lab1.example.org" || signer.CACertFile != w.caFile || signer.WorkDir != w.runDir || signer.Robot != o.Robot {
		t.Errorf("signer %+v", signer)
	}
	if tok, err := signer.Token(f.ctx); err != nil || tok != deployerToken {
		t.Errorf("cosign signs with the deployer's own token, got %q %v", tok, err)
	}
	key, err := os.ReadFile(signer.PublicKeyFile)
	if err != nil || string(key) != signingPEM {
		t.Errorf("cosign public key file: %q %v", key, err)
	}

	// A gate failure keeps its exit status 8 and its artefact.
	f.promErr = &mirror.Error{Component: "example-app", Ref: "harbor.lab1.example.org/officina-mirror/x@sha256:00", Reason: "critical findings"}
	err = w.promote(f.ctx)
	var me *mirror.Error
	if !errors.As(err, &me) || me.ExitCode() != 8 {
		t.Errorf("gate failure: %v", err)
	}
}

func TestStage3WiringPromoteNeedsTheSigningKey(t *testing.T) {
	f := newStage3Fixture(t)
	w, _ := f.wiring()
	if err := w.generateSecrets(f.ctx, f.kube); err != nil {
		t.Fatal(err)
	}
	if err := f.kube.CoreV1().ConfigMaps(systemNS).Delete(f.ctx, openbao.SigningKeyConfigMap, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.promote(f.ctx); err == nil || !strings.Contains(err.Error(), "signing public key") {
		t.Errorf("no published key: %v", err)
	}
	if len(f.promoted) != 0 {
		t.Error("images were promoted without the signing key")
	}
	f.harbor.unavailable = 1
	if err := w.promote(f.ctx); err == nil {
		t.Error("promotion without a robot account")
	}
}

func TestStage3WiringRepointsTheAddons(t *testing.T) {
	f := newStage3Fixture(t)
	w, _ := f.wiring()
	if err := w.repoint(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.repoints) != 1 {
		t.Fatalf("re-points %d", len(f.repoints))
	}
	o := f.repoints[0]
	if o.MirrorHost != "harbor.lab1.example.org" || o.Lock != f.lock || o.AddonsDir != f.env.addonsDir {
		t.Errorf("re-point options %+v", o.AddonOptions)
	}
	if !slices.Equal(o.Nodes, servers) {
		t.Errorf("pre-pull nodes %v", o.Nodes)
	}
	if o.Transport != f.sess.d.transport || o.Applier == nil {
		t.Error("the re-point must use the run's SSH transport and applier")
	}
	if o.LabValues["k8sServiceHost"] != servers[0] || o.LabValues["k8sServicePort"] != apiServerPort {
		t.Errorf("lab values %v", o.LabValues)
	}
}

func TestStage3WiringWaitsForTheReleases(t *testing.T) {
	f := newStage3Fixture(t)
	w, _ := f.wiring()
	three := int32(3)
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "harbor"}}
	core := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "officina-harbor-core", Namespace: "harbor"}, Spec: appsv1.DeploymentSpec{Replicas: &three}, Status: appsv1.DeploymentStatus{ReadyReplicas: 1}}
	for _, o := range []runtime.Object{ns, core} {
		if err := f.kube.Tracker().Add(o); err != nil {
			t.Fatal(err)
		}
	}
	err := w.waitHealthy(f.ctx, f.kube)
	if err == nil || !strings.Contains(err.Error(), "harbor/officina-harbor-core") {
		t.Errorf("not ready: %v", err)
	}
	core.Status.ReadyReplicas = 3
	if _, err := f.kube.AppsV1().Deployments("harbor").UpdateStatus(f.ctx, core, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.waitHealthy(f.ctx, f.kube); err != nil {
		t.Errorf("ready: %v", err)
	}
}

// stage3Tofu records the targeted plans of stage 3; every phase plans no
// change, as on a lab where stage 3 is already installed.
type stage3Tofu struct{ log *eventLog }

func (t stage3Tofu) PlanTargets(_ context.Context, _, planFile string, _ map[string]any, _, env []string) ([]byte, error) {
	t.log.add("tofu:" + strings.TrimSuffix(filepath.Base(planFile), ".plan") + ":" + strings.Join(env, ","))
	return []byte(`{"format_version": "1.2", "resource_changes": []}`), nil
}

func (t stage3Tofu) ApplyEnv(context.Context, string, string, []string) error {
	t.log.add("tofu:apply")
	return nil
}

// stage2Tofu answers the re-apply of stage 2 with the update of the helper
// image, then records the apply.
type stage2Tofu struct{ log *eventLog }

func (t stage2Tofu) PlanWith(_ context.Context, _, planFile string, vars map[string]any) ([]byte, error) {
	t.log.add("stage2:plan:" + filepath.Base(planFile))
	return json.Marshal(map[string]any{"format_version": "1.2", "resource_changes": []any{map[string]any{
		"address": "kubernetes_config_map_v1.local_path", "change": map[string]any{"actions": []string{"update"}},
	}}})
}

func (t stage2Tofu) Apply(_ context.Context, _, planFile string) error {
	t.log.add("stage2:apply:" + filepath.Base(planFile))
	return nil
}

func TestStage3WiringRunsTheStepsInOrder(t *testing.T) {
	f := newStage3Fixture(t)
	stage2 := &stages.Stage2{Config: f.cfg, Lock: f.lock, PlanDir: t.TempDir(), Tofu: stage2Tofu{log: f.log}}
	w, opts := f.wiring()
	s3 := w.stage(stage2, opts)
	s3.Tofu = stage3Tofu{log: f.log}
	ready := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "openbao", Namespace: "openbao"}}
	if err := f.kube.Tracker().Add(ready); err != nil {
		t.Fatal(err)
	}
	if err := s3.Run(f.ctx, &stages.RunContext{Plan: &planner.Plan{}}); err != nil {
		t.Fatalf("stage 3: %v\n%s", err, f.stderr.String())
	}
	order := []string{
		"tofu:tofu-stage3-system:",
		"tofu:tofu-stage3-namespaces:",
		"tofu:tofu-stage3-bootstrap:" + stages.HarborDatabasePasswordEnv + "=",
		"openbao:GET /v1/sys/init",
		"openbao:POST /v1/auth/kubernetes/login",
		"harbor:HEAD /api/v2.0/projects",
		"harbor:PUT /api/v2.0/system/CVEAllowlist",
		"harbor:POST /api/v2.0/robots",
		"promote",
		"repoint",
		"stage2:plan:tofu-stage2-reapply.plan",
		"stage2:apply:tofu-stage2-reapply.plan",
		"tofu:tofu-stage3-foundation:" + stages.HarborDatabasePasswordEnv + "=",
	}
	last := -1
	for _, step := range order {
		i := f.log.first(step)
		if i < 0 || i < last {
			t.Fatalf("step %q at %d, after %d: %v", step, i, last, f.log.all())
		}
		last = i
	}
	if f.sess.signingKey != signingPEM {
		t.Errorf("the run's evidence header did not get the signing key: %q", f.sess.signingKey)
	}
	if s3.PlanDir != filepath.Join(w.runDir, "tofu") {
		t.Errorf("plan directory %q", s3.PlanDir)
	}
	if _, ok := s3.Kube(f.ctx); ok != nil {
		t.Errorf("stage 3 cluster: %v", ok)
	}
}

var argoApplications = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applications"}

func argoApplication(name, rev string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("argoproj.io/v1alpha1")
	u.SetKind("Application")
	u.SetNamespace("argocd")
	u.SetName(name)
	_ = unstructured.SetNestedField(u.Object, rev, "spec", "source", "targetRevision")
	_ = unstructured.SetNestedField(u.Object, rev, "spec", "source", "helm", "valuesObject", "git", "revision")
	_ = unstructured.SetNestedField(u.Object, "Synced", "status", "sync", "status")
	_ = unstructured.SetNestedField(u.Object, rev, "status", "sync", "revision")
	_ = unstructured.SetNestedField(u.Object, "Healthy", "status", "health", "status")
	return u
}

// On an installed lab at an earlier revision stage 3 moves the root
// application to the run's revision before it plans the secret store's
// release, only with the plan, and goes on when the admission application
// does not follow in time.
func TestStage3WiringMovesTheRootApplicationBeforeTheSecretStore(t *testing.T) {
	const earlier = "fedcba9876543210fedcba9876543210fedcba98"
	run := func(t *testing.T, plan *planner.Plan) (*stage3Fixture, error) {
		f := newStage3Fixture(t)
		for _, a := range []*unstructured.Unstructured{argoApplication(stages.RootApplication, earlier), argoApplication(stages.AdmissionApplication, earlier)} {
			if err := f.dyn.Tracker().Add(a); err != nil {
				t.Fatal(err)
			}
		}
		f.dyn.PrependReactor("patch", "applications", func(a k8stesting.Action) (bool, runtime.Object, error) {
			f.log.add("argocd:patch:" + a.(k8stesting.PatchAction).GetName())
			return false, nil, nil
		})
		stage2 := &stages.Stage2{Config: f.cfg, Lock: f.lock, PlanDir: t.TempDir(), Tofu: stage2Tofu{log: f.log}}
		w, opts := f.wiring()
		s3 := w.stage(stage2, opts)
		s3.Tofu = stage3Tofu{log: f.log}
		if err := f.kube.Tracker().Add(&appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "openbao", Namespace: "openbao"}}); err != nil {
			t.Fatal(err)
		}
		return f, s3.Run(f.ctx, &stages.RunContext{Plan: plan})
	}

	planned := &planner.Plan{}
	planned.Infrastructure.Changes = []planner.InfraChange{{Stage: stages.Stage3Name, Resource: stages.RootApplicationRelease, Action: planner.ActionUpdate}}
	f, err := run(t, planned)
	if err != nil {
		t.Fatalf("stage 3: %v\n%s", err, f.stderr.String())
	}
	patch, bootstrap := f.log.first("argocd:patch:"+stages.RootApplication), f.log.first("tofu:tofu-stage3-bootstrap:")
	if patch < 0 || bootstrap < 0 || patch > bootstrap {
		t.Fatalf("root application moved at %d, secret store's release planned at %d: %v", patch, bootstrap, f.log.all())
	}
	root, err := f.dyn.Resource(argoApplications).Namespace("argocd").Get(f.ctx, stages.RootApplication, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rev, _, _ := unstructured.NestedString(root.Object, "spec", "source", "targetRevision"); rev != f.cfg.Git.Revision {
		t.Errorf("root application at %s, want %s", rev, f.cfg.Git.Revision)
	}
	// Nothing reconciles the admission application in this test: the stage
	// says so and has gone on.
	logged := f.stderr.String()
	if !strings.Contains(logged, "moved the root application") || !strings.Contains(logged, "not in place yet") || !strings.Contains(logged, "admission (Synced, Healthy, fedcba987654)") {
		t.Errorf("the stage did not say what it did and what is pending:\n%s", logged)
	}

	// Without the update in the run's plan nothing is moved and the stage stops.
	f, err = run(t, &planner.Plan{})
	var u *stages.UnplannedChangeError
	if !errors.As(err, &u) || u.Resource != stages.RootApplicationRelease {
		t.Fatalf("stage 3: %v, want the unplanned update of the root application", err)
	}
	if f.log.first("argocd:patch:") >= 0 || f.log.first("tofu:tofu-stage3-bootstrap:") >= 0 {
		t.Errorf("continued after the refusal: %v", f.log.all())
	}
}

func TestLoadExceptions(t *testing.T) {
	exc, err := loadExceptions(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil || exc == nil || len(exc.Exceptions) != 0 {
		t.Errorf("without the file no exception applies: %v %v", exc, err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if os.Geteuid() != 0 {
		if _, err := loadExceptions(filepath.Join(dir, "x.yaml")); err == nil {
			t.Error("an unreadable exception file passed")
		}
	}
}

func TestSyncManagedSecretsWithoutGeneratedSecrets(t *testing.T) {
	err := syncManagedSecrets(context.Background(), fake.NewClientset(), openbao.NewClient("http://192.0.2.1:1", nil), "", io.Discard)
	if err == nil {
		t.Error("managed secrets synced without the generated Secrets")
	}
}

func TestStage3HelperPromotionFailurePreventsMirroredUse(t *testing.T) {
	for _, failure := range []string{"copy", "scan", "sign"} {
		t.Run(failure, func(t *testing.T) {
			f := newStage3Fixture(t)
			stage2 := &stages.Stage2{Config: f.cfg, Lock: f.lock, PlanDir: t.TempDir(), Tofu: stage2Tofu{log: f.log}}
			w, opts := f.wiring()
			refusal := &mirror.Error{Component: "debian-13-slim", Reason: failure + " refused"}
			w.env.promoteAll = func(context.Context, mirror.Options) ([]mirror.Result, error) {
				f.log.add("helper-promotion-refused")
				return nil, refusal
			}
			s3 := w.stage(stage2, opts)
			s3.Tofu = stage3Tofu{log: f.log}
			ready := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "openbao", Namespace: "openbao"}}
			if err := f.kube.Tracker().Add(ready); err != nil {
				t.Fatal(err)
			}
			if err := s3.Run(f.ctx, &stages.RunContext{Plan: &planner.Plan{}}); !errors.Is(err, refusal) {
				t.Fatalf("helper promotion error lost: %v", err)
			}
			if f.log.first("helper-promotion-refused") < 0 {
				t.Fatal("promotion not reached")
			}
			for _, forbidden := range []string{"repoint", "stage2:plan:", "stage2:apply:", "tofu:tofu-stage3-foundation:"} {
				if f.log.first(forbidden) >= 0 {
					t.Fatalf("used mirrored references after failure: %v", f.log.all())
				}
			}
		})
	}
}
