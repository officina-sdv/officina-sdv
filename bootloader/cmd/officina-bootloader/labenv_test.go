// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo/buildinfotest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/inventory"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote/remotetest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/testsupport/fakes3"
)

const (
	planSamples = "../../../conformance/testdata/plan"
	recordsDir  = "../../../conformance/testdata/records"

	pendingRunID   = "01JBQ5X3Z9K8M2N4P6R7T0V1W2"
	spooledEventID = "01JBQ7A0B1C2D3E4F5G6H7J8K9"
	evidenceKey    = "AKIDEVIDENCEWRITER"
	systemNS       = "officina-system"
	runLease       = "officina-bootloader-run"
	tofuLockPrefix = "lock-tfstate-default-"
)

var servers = []string{"192.0.2.11", "192.0.2.12", "192.0.2.13"}

// labEnv is one deployer host with its fakes: a container file system, a
// state volume, the lab's servers, its cluster and its S3 store.
type labEnv struct {
	t        *testing.T
	root     string // container file system; configuration paths resolve below it
	state    string // deployer state volume (/var/lib/officina-bootloader)
	scenario string // plan samples the fake runners return
	fresh    bool   // no cluster yet

	ssh   *remotetest.Fake
	kube  *fake.Clientset
	store *fakes3.Server
	tofu  *fakeTofu

	pendingRecord []byte
	spooledEvent  []byte

	preflightEnv planner.Environment
	signInErr    error
	// signInRoles are the platform roles of the signed-in operator.
	signInRoles []string
	// deviceFlow is the login command's device sign-in, when set.
	deviceFlow func(cfgZone, runID string) *identity.DeviceFlow
	// operatorSignIn leaves the sign-in and the object store credentials to
	// the production wiring: the device sign-in of deviceFlow, and roles
	// assumed at the fake store's STS with the operator's access token.
	operatorSignIn bool
	smokePassed    bool
	smokeCalls     int
	// smokeInputs are the inputs the smoke suite received, call by call.
	smokeInputs []smokeInput
	// smokeHeaders are the record header files as the suite saw them.
	smokeHeaders [][]byte
	kubeCalls    int
	// identity is the verified deployer identity of the run, when set;
	// signatures is the run's signature lookup.
	identity   *buildinfo.Identity
	signatures inventory.Signatures
	// shares answers the share prompts.
	shares openbao.ShareReader
	// secretMeta answers the metadata reads of plan, when set.
	secretMeta planner.MetadataReader
	// certCalls counts the client certificates requested over SSH for an
	// unverified run; sshCallsAtCert is the number of SSH calls made
	// before the first one.
	certCalls      int
	sshCallsAtCert int
	// registryErr is the answer of the lab registry's health check.
	registryErr error
	// resets counts the lab resets; resetErr is their answer.
	resets   int
	resetErr error
}

func newLabEnv(t *testing.T, scenario string, fresh bool) *labEnv {
	t.Helper()
	e := &labEnv{t: t, root: t.TempDir(), state: t.TempDir(), scenario: scenario, fresh: fresh, smokePassed: true,
		signInRoles: []string{"officina-admin"}}
	// Every record is built by the evidence builder, which needs a
	// verified deployer identity.
	id := buildinfotest.Verified(t)
	e.identity, e.signatures = &id, signedEverywhere{}
	e.writeConfig()

	// One evidence record that an earlier apply could not upload, and one
	// audit event spooled while the bucket was unreachable.
	rec, err := os.ReadFile(filepath.Join(recordsDir, "evidence-valid.json"))
	if err != nil {
		t.Fatal(err)
	}
	e.pendingRecord = rec
	e.writeState(filepath.Join("pending-upload", pendingRunID+".json"), rec)
	events, err := os.ReadFile(filepath.Join(recordsDir, "audit-valid.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := bytes.Cut(events, []byte("\n"))
	e.spooledEvent = append(first, '\n')
	e.writeState(filepath.Join("audit-spool", spooledEventID+".ndjson"), e.spooledEvent)

	e.ssh = &remotetest.Fake{}
	if fresh {
		// Servers with only an operating system: every probe for RKE2 or its
		// files finds nothing.
		e.ssh.On("", ".*", remote.Result{ExitCode: 1})
	}

	tfstate := func(stage string) runtime.Object {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: systemNS, Name: "tfstate-default-" + stage},
			Data: map[string][]byte{"tfstate": []byte("{}")}}
	}
	e.kube = fake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: systemNS}},
		tfstate("stage2"), tfstate("stage3"),
	)
	e.kube.ClearActions()
	e.tofu = &fakeTofu{env: e}

	e.store = fakes3.New(t)
	if !fresh {
		e.store.CreateBucket("officina-evidence")
		e.store.CreateBucket("officina-audit")
	}
	return e
}

func (e *labEnv) writeState(rel string, data []byte) {
	e.t.Helper()
	writeFile(e.t, filepath.Join(e.state, rel), data, 0o600)
}

func writeFile(t *testing.T, p string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, mode); err != nil {
		t.Fatal(err)
	}
}

// writeConfig writes the example lab configuration and the files it names:
// a CA certificate with its key, the SSH key and the known hosts.
func (e *labEnv) writeConfig() {
	t := e.t
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Lab CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(e.root, "etc/officina/ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	writeFile(t, filepath.Join(e.root, "run/secrets/officina/ca.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600)

	_, sshKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(sshKey, "")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(e.root, "run/secrets/officina/ssh_ed25519"), pem.EncodeToMemory(block), 0o600)
	hostPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(hostPub)
	if err != nil {
		t.Fatal(err)
	}
	var kh strings.Builder
	for _, s := range servers {
		kh.WriteString(s + " " + string(ssh.MarshalAuthorizedKey(pub)))
	}
	writeFile(t, filepath.Join(e.root, "etc/officina/known_hosts"), []byte(kh.String()), 0o644)

	lab, err := os.ReadFile("../../../conformance/testdata/config/valid/lab.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// The revision a released deployer defaults to; the evidence builder
	// requires one.
	lab = append(lab, []byte("git: {revision: "+buildinfotest.Revision+"}\n")...)
	writeFile(t, filepath.Join(e.root, "etc/officina/lab.yaml"), lab, 0o644)
}

func (e *labEnv) sample(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(planSamples, e.scenario, name))
}

// fakeAnsible returns the check-mode sample of a stage.
type fakeAnsible struct{ env *labEnv }

func (f fakeAnsible) Check(_ context.Context, stage string) ([]byte, error) {
	b, err := f.env.sample("ansible-" + stage + ".json")
	if errors.Is(err, os.ErrNotExist) {
		return []byte(`{"plays": [], "stats": {}}`), nil
	}
	return b, err
}

// fakeTofu behaves like `tofu plan` with the kubernetes backend: it takes the
// state lock Lease of the stage, writes the plan file, releases the lock and
// returns the `tofu show -json` sample of the stage. On a fresh lab there is
// no cluster and so no kubernetes backend: the plan is made without a state
// lock and takes no Lease.
type fakeTofu struct {
	env       *labEnv
	mu        sync.Mutex
	planFiles []string
}

func (f *fakeTofu) Plan(ctx context.Context, stage, planFile string) ([]byte, error) {
	f.mu.Lock()
	f.planFiles = append(f.planFiles, planFile)
	f.mu.Unlock()
	if f.env.fresh {
		if err := os.WriteFile(planFile, []byte("plan"), 0o600); err != nil {
			return nil, err
		}
		return f.env.sample("tofu-" + stage + ".json")
	}
	leases := f.env.kube.CoordinationV1().Leases(systemNS)
	holder := "tofu"
	if _, err := leases.Create(ctx, &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: tofuLockPrefix + stage},
		Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder}}, metav1.CreateOptions{}); err != nil {
		return nil, err
	}
	if err := os.WriteFile(planFile, []byte("plan"), 0o600); err != nil {
		return nil, err
	}
	if err := leases.Delete(ctx, tofuLockPrefix+stage, metav1.DeleteOptions{}); err != nil {
		return nil, err
	}
	b, err := f.env.sample("tofu-" + stage + ".json")
	if errors.Is(err, os.ErrNotExist) {
		return []byte(`{"format_version": "1.2", "resource_changes": []}`), nil
	}
	return b, err
}

type fakeAddons struct{ env *labEnv }

func (f fakeAddons) Diff(context.Context) ([]byte, error) { return f.env.sample("addons.diff") }

type fakeGitOps struct{ env *labEnv }

func (f fakeGitOps) Diff(_ context.Context, _ string) ([]byte, error) {
	return f.env.sample("applications.json")
}

func (f fakeGitOps) RootApplications(_ context.Context, _ string) ([]byte, error) {
	b, err := f.env.sample("root-applications.yaml")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// deps wires the fakes into the program.
func (e *labEnv) deps(stdout, stderr *bytes.Buffer) deps {
	d := e.fakeDeps(stdout, stderr)
	if e.operatorSignIn {
		d.signIn, d.s3Credentials, d.s3RoleCredentials = nil, nil, nil
		d.identityHealthy = func(context.Context) bool { return true }
	}
	return d
}

func (e *labEnv) fakeDeps(stdout, stderr *bytes.Buffer) deps {
	return deps{
		stdout: stdout,
		stderr: stderr,
		verify: func(context.Context) (buildinfo.Identity, error) {
			if e.identity != nil {
				return *e.identity, nil
			}
			return buildinfo.Identity{}, nil
		},
		signatures: e.signatures,
		shares:     e.shares,
		secretMeta: func(context.Context) (planner.MetadataReader, error) {
			if e.secretMeta == nil {
				return nil, errNoSecretMetadata
			}
			return e.secretMeta, nil
		},
		stateDir:  e.state,
		fsRoot:    e.root,
		transport: e.ssh,
		kube: func(context.Context) (kubernetes.Interface, error) {
			e.kubeCalls++
			if e.fresh {
				return nil, errNoCluster
			}
			return e.kube, nil
		},
		ansible: fakeAnsible{env: e},
		tofu:    e.tofu,
		addons:  fakeAddons{env: e},
		gitops:  fakeGitOps{env: e},
		preflight: func(ctx context.Context, in preflightInput) (planner.Environment, error) {
			// Read-only probes, as the real preflight makes them.
			for _, s := range servers {
				if _, err := in.Transport.Run(ctx, s, "cat /etc/os-release", nil); err != nil {
					return planner.Environment{}, err
				}
			}
			return e.preflightEnv, nil
		},
		signIn: func(context.Context) (planner.Operator, error) {
			if e.signInErr != nil {
				return planner.Operator{}, e.signInErr
			}
			return planner.Operator{Username: "jdoe", Verified: true, Roles: e.signInRoles}, nil
		},
		deviceFlow: e.deviceFlow,
		// The lab is installed (its identity provider exists) once it has
		// a cluster.
		installed: func() bool { return !e.fresh },
		certificate: func(context.Context) (*identity.Credential, error) {
			if e.certCalls == 0 {
				e.sshCallsAtCert = len(e.ssh.Calls())
			}
			e.certCalls++
			return &identity.Credential{Kubeconfig: "/run/officina/run/kubeconfig", NotAfter: time.Date(2026, 10, 30, 13, 0, 0, 0, time.UTC)}, nil
		},
		registry: func(context.Context) error { return e.registryErr },
		s3RoleCredentials: func(_ context.Context, role string) (s3Credentials, error) {
			return s3Credentials{AccessKey: "AKID" + strings.ToUpper(strings.ReplaceAll(role, "-", "")), SecretKey: role + "-secret", SessionToken: "session"}, nil
		},
		reset: func(context.Context) error {
			e.resets++
			return e.resetErr
		},
		s3Endpoint: e.store.URL,
		s3Credentials: func(context.Context) (s3Credentials, error) {
			return s3Credentials{AccessKey: evidenceKey, SecretKey: "evidence-writer-secret", SessionToken: "session"}, nil
		},
		runSmoke: func(_ context.Context, in smokeInput) (smokeOutcome, error) {
			e.smokeCalls++
			e.smokeInputs = append(e.smokeInputs, in)
			if in.RecordHeader != "" {
				if data, err := os.ReadFile(in.RecordHeader); err == nil {
					e.smokeHeaders = append(e.smokeHeaders, data)
				}
			}
			verdict := "pass"
			if !e.smokePassed {
				verdict = "fail"
			}
			return smokeOutcome{Passed: e.smokePassed, Checks: []evidence.CheckResult{{Name: "smoke.cluster", Suite: "smoke", Verdict: verdict}}}, nil
		},
		now: func() time.Time { return time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC) },
	}
}

func (e *labEnv) run(args ...string) result {
	e.t.Helper()
	var out, errOut bytes.Buffer
	code := run(append(args, "--config", "/etc/officina/lab.yaml"), e.deps(&out, &errOut))
	return result{code: code, stdout: out.String(), stderr: errOut.String()}
}

// kubeWrites returns every recorded Kubernetes action that changes an object.
func (e *labEnv) kubeWrites() []k8stesting.Action {
	var out []k8stesting.Action
	for _, a := range e.kube.Actions() {
		switch a.GetVerb() {
		case "create", "update", "patch", "delete", "deletecollection":
			out = append(out, a)
		}
	}
	return out
}

func actionName(a k8stesting.Action) string {
	switch a := a.(type) {
	// UpdateAction has the same methods as CreateAction, so it matches here too.
	case k8stesting.CreateAction:
		if o, ok := a.GetObject().(metav1.Object); ok {
			return o.GetName()
		}
	case k8stesting.DeleteAction:
		return a.GetName()
	case k8stesting.PatchAction:
		return a.GetName()
	}
	return ""
}

func describe(a k8stesting.Action) string {
	return a.GetVerb() + " " + a.GetResource().Resource + " " + a.GetNamespace() + "/" + actionName(a)
}

// isLockWrite reports whether an action is a write of the run Lease or of an
// OpenTofu state lock Lease, the only Kubernetes writes plan may make.
func isLockWrite(a k8stesting.Action) bool {
	if a.GetResource().Resource != "leases" || a.GetNamespace() != systemNS {
		return false
	}
	n := actionName(a)
	return n == runLease || strings.HasPrefix(n, tofuLockPrefix)
}

// requireLocksReleased checks that no run Lease or OpenTofu state lock is
// held after the command returned.
func (e *labEnv) requireLocksReleased() {
	e.t.Helper()
	ctx := context.Background()
	l, err := e.kube.CoordinationV1().Leases(systemNS).Get(ctx, runLease, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
	case err != nil:
		e.t.Fatal(err)
	case l.Spec.HolderIdentity != nil && *l.Spec.HolderIdentity != "":
		e.t.Errorf("run Lease still held by %q", *l.Spec.HolderIdentity)
	}
	all, err := e.kube.CoordinationV1().Leases(systemNS).List(ctx, metav1.ListOptions{})
	if err != nil {
		e.t.Fatal(err)
	}
	for _, l := range all.Items {
		if strings.HasPrefix(l.Name, tofuLockPrefix) {
			e.t.Errorf("OpenTofu state lock %s still held", l.Name)
		}
	}
}

// requireRunLeaseTaken checks that the command did take the run Lease.
func (e *labEnv) requireRunLeaseTaken() {
	e.t.Helper()
	for _, a := range e.kubeWrites() {
		if a.GetResource().Resource == "leases" && actionName(a) == runLease && (a.GetVerb() == "create" || a.GetVerb() == "update") {
			return
		}
	}
	e.t.Error("the run Lease officina-system/officina-bootloader-run was never taken")
}

// requireNoServerWrite checks that nothing was written through SSH.
func (e *labEnv) requireNoServerWrite() {
	e.t.Helper()
	for _, c := range e.ssh.Writes() {
		e.t.Errorf("write on server %s: %q", c.Host, c.Cmd)
	}
}

// requirePendingRecordKept checks that the pending evidence record is still
// on the state volume, unchanged, and that nothing went under records/.
func (e *labEnv) requirePendingRecordKept() {
	e.t.Helper()
	got, err := os.ReadFile(filepath.Join(e.state, "pending-upload", pendingRunID+".json"))
	if err != nil {
		e.t.Fatalf("pending evidence record: %v", err)
	}
	if !bytes.Equal(got, e.pendingRecord) {
		e.t.Error("the pending evidence record was changed")
	}
	for _, r := range e.store.Requests() {
		if strings.HasPrefix(r.Key, "records/") && r.Method != "GET" && r.Method != "HEAD" {
			e.t.Errorf("write under records/: %s %s/%s", r.Method, r.Bucket, r.Key)
		}
	}
	if keys := e.store.Keys("officina-evidence", "records/"); len(keys) != 0 {
		e.t.Errorf("objects under records/: %v", keys)
	}
}

// requireOnlyAuditUploads checks that every S3 write is an audit object of the
// deployer in officina-audit, made with the evidence-writer credentials, and
// returns the uploaded bodies.
func (e *labEnv) requireOnlyAuditUploads() string {
	e.t.Helper()
	var bodies strings.Builder
	writes := e.store.Writes()
	if len(writes) == 0 {
		e.t.Error("no audit event was uploaded")
	}
	for _, w := range writes {
		if w.Bucket != "officina-audit" || !strings.HasPrefix(w.Key, "audit/deployer/") || w.Method != "PUT" {
			e.t.Errorf("S3 write outside audit/deployer/ of officina-audit: %s %s/%s", w.Method, w.Bucket, w.Key)
			continue
		}
		if w.AccessKey != evidenceKey {
			e.t.Errorf("audit upload %s not signed with the evidence-writer credentials (access key %q)", w.Key, w.AccessKey)
		}
		bodies.Write(w.Body)
	}
	return bodies.String()
}
