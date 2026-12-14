// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package evidence_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/inventory"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/s3sts"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/schemas"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/testsupport/fakes3"
	"github.com/officina-sdv/officina-sdv/conformance/testdata/secrets"
)

const (
	runID      = "01JBQ5X3Z9K8M2N4P6R7T0V1W2"
	revision   = "0123456789abcdef0123456789abcdef01234567"
	accessKey  = "EVIDENCEWRITERKEY"
	secretKey  = "evidence-writer-secret-5e4d3c"
	sessionTok = "evidence-writer-session-7f6e5d"
	pubKey     = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEexampleexampleexampleexample\n-----END PUBLIC KEY-----\n"
	keyFP      = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

var (
	started = time.Date(2026, 10, 29, 8, 0, 0, 0, time.UTC)
	ended   = time.Date(2026, 10, 29, 11, 10, 0, 0, time.UTC)
	now     = time.Date(2026, 10, 29, 11, 11, 0, 0, time.UTC)
)

type creds struct{ err error }

func (c creds) Retrieve(context.Context) (s3sts.Credentials, error) {
	if c.err != nil {
		return s3sts.Credentials{}, c.err
	}
	return s3sts.Credentials{AccessKeyID: accessKey, SecretAccessKey: secretKey, SessionToken: sessionTok, Expiration: now.Add(time.Hour)}, nil
}

// verifiedIdentity returns a deployer identity verified against an
// in-process registry, the only way to obtain one.
func verifiedIdentity(t *testing.T) buildinfo.Identity {
	t.Helper()
	self := []byte("officina-bootloader test binary")
	sum := sha256.Sum256(self)
	hash := hex.EncodeToString(sum[:])
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	repo := strings.TrimPrefix(srv.URL, "http://") + "/officina-sdv/officina-bootloader"
	img, err := mutate.Config(empty.Image, v1.Config{Labels: map[string]string{
		buildinfo.LabelRevision: revision, buildinfo.LabelBinarySHA256: hash,
	}})
	if err != nil {
		t.Fatal(err)
	}
	ref, err := name.ParseReference(repo + ":test")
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
	id, err := buildinfo.Verify(context.Background(), buildinfo.Options{
		ImageRef: repo + "@" + d.String(),
		Baked:    buildinfo.Values{VCSRevision: revision, BinarySHA256: hash},
		ReadSelf: func() ([]byte, error) { return self, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// fixture holds the inputs of one test: a state directory with an
// installation record, a configuration file that refers to secret files
// containing the canary, and a verified identity.
type fixture struct {
	stateDir   string
	configPath string
	configHash string
	canary     string
	identity   buildinfo.Identity
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{stateDir: t.TempDir(), identity: verifiedIdentity(t)}
	sec, err := secrets.Generate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f.canary = sec.Canary
	cfg := "apiVersion: bootloader.officina-sdv.github.io/v1alpha1\nkind: LabConfig\nlab: {name: lab1, dnsZone: lab1.example.org}\n" +
		"certificateAuthority:\n  certificate: " + sec.CACert + "\n  privateKey: {path: " + sec.CAKey + "}\n"
	for _, p := range sec.CanaryFiles {
		cfg += "# secret file: " + p + "\n"
	}
	f.configPath = filepath.Join(t.TempDir(), "lab.yaml")
	if err := os.WriteFile(f.configPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(cfg))
	f.configHash = "sha256:" + hex.EncodeToString(sum[:])
	state := `{"labName":"lab1","firstPlanAt":"2026-10-29T07:30:00Z","clusterCreatedAt":"2026-10-29T08:40:00Z"}`
	if err := os.WriteFile(filepath.Join(f.stateDir, "install-state.json"), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) completed() evidence.Input {
	return evidence.Input{
		RunID:       runID,
		LabName:     "lab1",
		Profile:     "minimum",
		Target:      "servers",
		Identity:    f.identity,
		GitRevision: revision,
		ConfigPath:  f.configPath,
		SigningKey:  &evidence.SigningKey{PublicKeyPEM: pubKey, Fingerprint: keyFP},
		StartedAt:   started,
		EndedAt:     ended,
		Operator:    evidence.Operator{Username: "jdoe", Verified: false, OSUser: "officina", DeclaredName: "jdoe"},
		Manifest:    &inventory.Manifest{Components: []inventory.Component{}, Running: []inventory.Running{}, Deviations: []inventory.Deviation{}},
		Smoke: evidence.Smoke{Verdict: "pass", Checks: []evidence.CheckResult{
			{Name: "smoke.cluster", Suite: "smoke", Verdict: "pass", StartedAt: ended.Add(-10 * time.Minute), EndedAt: ended.Add(-9 * time.Minute)},
			{Name: "smoke.evidence-worm", Suite: "smoke", Verdict: "pass", StartedAt: ended.Add(-9 * time.Minute), EndedAt: ended.Add(-8 * time.Minute)},
		}},
		Stages:   []evidence.StageTiming{{Name: "stage1", StartedAt: started, EndedAt: started.Add(time.Hour)}},
		Hardware: []evidence.Hardware{{Hostname: "node1", CPUCores: 16, MemoryBytes: 68719476736, DataDiskBytes: 322122547200, OS: "Ubuntu 24.04"}},
		StateDir: f.stateDir,
		Outcome:  evidence.Outcome{Result: evidence.ResultCompleted, StageReached: 5, ExitCode: 0},
	}
}

func (f *fixture) aborted(stage, exit int, reason string) evidence.Input {
	in := f.completed()
	in.SigningKey = nil
	in.Smoke = evidence.Smoke{}
	in.Outcome = evidence.Outcome{Result: evidence.ResultAborted, StageReached: stage, ExitCode: exit, Reason: reason}
	return in
}

func build(t *testing.T, in evidence.Input) (*evidence.Record, map[string]any, []byte) {
	t.Helper()
	r, err := evidence.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	data, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.ValidateJSON("evidence-record", data); err != nil {
		t.Fatalf("record does not validate: %v\n%s", err, data)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return r, doc, data
}

func obj(doc map[string]any, key string) map[string]any {
	m, _ := doc[key].(map[string]any)
	return m
}

func TestCompletedRecord(t *testing.T) {
	f := newFixture(t)
	r, doc, data := build(t, f.completed())

	if doc["recordId"] != runID || r.ObjectKey() != "records/lab1/2026/10/"+runID+".json" {
		t.Errorf("record id %v, key %s", doc["recordId"], r.ObjectKey())
	}
	h := obj(doc, "header")
	want := map[string]any{
		"labName":               "lab1",
		"deployerImage":         f.identity.Image(),
		"deployerDigest":        f.identity.Digest(),
		"gitRevision":           revision,
		"configHash":            f.configHash,
		"signingPublicKey":      pubKey,
		"signingKeyFingerprint": keyFP,
		"startedAt":             "2026-10-29T08:00:00Z",
		"endedAt":               "2026-10-29T11:10:00Z",
	}
	for k, v := range want {
		if h[k] != v {
			t.Errorf("header %s: %v, want %v", k, h[k], v)
		}
	}
	op := obj(h, "operator")
	if op["username"] != "jdoe" || op["verified"] != false || op["osUser"] != "officina" || op["declaredName"] != "jdoe" {
		t.Errorf("operator: %v", op)
	}
	if late, ok := h["uploadedLate"]; ok && late != false {
		t.Errorf("uploadedLate on a fresh record: %v", late)
	}
	out := obj(doc, "outcome")
	if out["result"] != "completed" || out["stageReached"] != float64(5) || out["exitCode"] != float64(0) {
		t.Errorf("outcome: %v", out)
	}
	if obj(doc, "timings")["firstPlanAt"] != "2026-10-29T07:30:00Z" {
		t.Errorf("firstPlanAt not taken from the installation record: %v", obj(doc, "timings"))
	}
	if bytes.Contains(data, []byte(f.canary)) {
		t.Error("record contains the canary")
	}
}

func TestChecksAreCheckNamesOnly(t *testing.T) {
	f := newFixture(t)
	in := f.completed()
	in.Smoke.Checks = append(in.Smoke.Checks, evidence.CheckResult{Name: "S3 bucket gate", Suite: "smoke", Verdict: "pass", StartedAt: ended, EndedAt: ended})
	if _, err := evidence.Build(in); err == nil {
		t.Fatal("record with a check that is not a public check name accepted")
	}
}

func TestDeployerIdentityOnlyFromVerification(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeFor[evidence.Record](), reflect.TypeFor[evidence.Input]()} {
		for f := range typ.Fields() {
			if f.IsExported() && (strings.Contains(f.Name, "DeployerImage") || strings.Contains(f.Name, "DeployerDigest")) {
				t.Errorf("%s has a settable field %s", typ.Name(), f.Name)
			}
		}
	}
	for f := range reflect.TypeFor[evidence.Record]().Fields() {
		if f.IsExported() {
			t.Errorf("Record has an exported field %s; the record is built only by Build", f.Name)
		}
	}
	f := newFixture(t)
	in := f.completed()
	in.Identity = buildinfo.Identity{}
	if _, err := evidence.Build(in); err == nil {
		t.Fatal("record built without a verified deployer identity")
	}
}

func TestCompletedRecordNeedsTheSigningKey(t *testing.T) {
	f := newFixture(t)
	in := f.completed()
	in.SigningKey = nil
	if _, err := evidence.Build(in); err == nil {
		t.Error("completed record without the signing key accepted")
	}
	in = f.completed()
	in.Outcome.StageReached = 4
	if _, err := evidence.Build(in); err == nil {
		t.Error("completed record before stage 5 accepted")
	}
}

func TestAbortedRecords(t *testing.T) {
	f := newFixture(t)

	// Exit 8 at stage 3, before the signing key exists.
	_, doc, _ := build(t, f.aborted(3, 8, "artefact digest differs from the component lock"))
	out := obj(doc, "outcome")
	if out["result"] != "aborted" || out["stageReached"] != float64(3) || out["exitCode"] != float64(8) || out["reason"] == "" {
		t.Errorf("outcome: %v", out)
	}
	smoke := obj(doc, "smoke")
	if smoke["verdict"] != "fail" {
		t.Errorf("aborted smoke verdict: %v", smoke["verdict"])
	}
	if checks, ok := smoke["checks"].([]any); !ok || len(checks) != 0 {
		t.Errorf("aborted before stage 5: checks %v, want an empty list", smoke["checks"])
	}
	if _, ok := obj(doc, "header")["signingPublicKey"]; ok {
		t.Error("signing key in a record aborted before it existed")
	}

	// Exit 1 at a stage the build does not register.
	_, doc, _ = build(t, f.aborted(4, 1, "stage 4 is not implemented in this build"))
	if obj(doc, "outcome")["exitCode"] != float64(1) {
		t.Errorf("outcome: %v", obj(doc, "outcome"))
	}

	// Stage 5 had started: the checks run so far are kept, the verdict is fail.
	in := f.aborted(5, 5, "smoke check failed")
	in.SigningKey = &evidence.SigningKey{PublicKeyPEM: pubKey, Fingerprint: keyFP}
	in.Smoke = f.completed().Smoke
	_, doc, _ = build(t, in)
	if s := obj(doc, "smoke"); s["verdict"] != "fail" || len(s["checks"].([]any)) != 2 {
		t.Errorf("aborted at stage 5: smoke %v", s)
	}

	// An aborted record needs a reason and a non-zero exit status.
	if _, err := evidence.Build(f.aborted(3, 8, "")); err == nil {
		t.Error("aborted record without a reason accepted")
	}
	if _, err := evidence.Build(f.aborted(3, 0, "stopped")); err == nil {
		t.Error("aborted record with exit 0 accepted")
	}
}

func TestRefusedBeforeStageOneBuildsNoRecord(t *testing.T) {
	f := newFixture(t)
	for _, exit := range []int{2, 3, 7, 9} {
		in := f.aborted(0, exit, "refused before any change")
		r, err := evidence.Build(in)
		if !errors.Is(err, evidence.ErrNoRecord) || r != nil {
			t.Errorf("exit %d before stage 1: got %v, %v; want ErrNoRecord", exit, r, err)
		}
	}
}

func newUploader(t *testing.T, s *fakes3.Server, stateDir string, src s3sts.CredentialSource) *evidence.Uploader {
	t.Helper()
	return &evidence.Uploader{
		Endpoint:      s.URL,
		Bucket:        "officina-evidence",
		Credentials:   src,
		StateDir:      stateDir,
		RetentionDays: 1095,
		HTTPClient:    s.Client(),
		Now:           func() time.Time { return now },
	}
}

func TestUpload(t *testing.T) {
	if evidence.WriterRole != "evidence-writer" {
		t.Fatalf("WriterRole: %s", evidence.WriterRole)
	}
	f := newFixture(t)
	s := fakes3.New(t)
	s.CreateBucket("officina-evidence")
	r, _, data := build(t, f.completed())

	if err := newUploader(t, s, f.stateDir, creds{}).Store(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	key := "records/lab1/2026/10/" + runID + ".json"
	o := s.Latest("officina-evidence", key)
	if o == nil {
		t.Fatalf("not stored under %s: %v", key, s.Keys("officina-evidence", ""))
	}
	if !bytes.Equal(o.Body, data) {
		t.Error("stored body differs from the record")
	}
	if o.LockMode != "COMPLIANCE" || !o.RetainUntil.Equal(now.AddDate(0, 0, 1095)) {
		t.Errorf("retention: %s until %v", o.LockMode, o.RetainUntil)
	}
	puts := s.Writes()
	if len(puts) != 1 {
		t.Fatalf("writes: %d", len(puts))
	}
	p := puts[0]
	if p.Header.Get("If-None-Match") != "*" {
		t.Error("upload without If-None-Match: *")
	}
	if p.Header.Get("X-Amz-Checksum-Sha256") == "" && p.Header.Get("Content-MD5") == "" {
		t.Error("upload without a checksum header")
	}
	if p.AccessKey != accessKey {
		t.Errorf("signed with %q, want the evidence-writer credentials", p.AccessKey)
	}
	if bytes.Contains(p.Body, []byte(secretKey)) || bytes.Contains(p.Body, []byte(sessionTok)) || bytes.Contains(p.Body, []byte(f.canary)) {
		t.Error("uploaded record carries a secret")
	}
	if entries, _ := os.ReadDir(filepath.Join(f.stateDir, evidence.PendingDir)); len(entries) != 0 {
		t.Errorf("pending files after a stored record: %v", entries)
	}

	// A second store of the same record is refused by the store, never overwritten.
	if err := newUploader(t, s, f.stateDir, creds{}).Store(context.Background(), r); err == nil {
		t.Error("second upload of the same record reported as stored")
	}
	if got := s.Latest("officina-evidence", key); got.VersionID != o.VersionID {
		t.Error("record overwritten")
	}
}

func TestPendingUploadAndLateUpload(t *testing.T) {
	f := newFixture(t)
	s := fakes3.New(t)
	s.CreateBucket("officina-evidence")
	s.SetUnavailable(true)
	r, _, _ := build(t, f.completed())
	ctx := context.Background()

	err := newUploader(t, s, f.stateDir, creds{}).Store(ctx, r)
	var pending *evidence.PendingError
	if !errors.As(err, &pending) || pending.ExitCode() != 6 {
		t.Fatalf("unavailable bucket: got %v, want a pending-upload error with exit 6", err)
	}
	if filepath.Dir(pending.Path) != filepath.Join(f.stateDir, evidence.PendingDir) {
		t.Errorf("pending file %s is not under the state directory", pending.Path)
	}
	saved, err := os.ReadFile(pending.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.ValidateJSON("evidence-record", saved); err != nil {
		t.Errorf("pending record: %v", err)
	}
	if bytes.Contains(saved, []byte(f.canary)) || bytes.Contains(saved, []byte(secretKey)) {
		t.Error("pending record carries a secret")
	}
	if st, err := os.Stat(pending.Path); err != nil || st.Mode().Perm()&0o077 != 0 {
		t.Errorf("pending file mode: %v %v", st.Mode(), err)
	}
	firstPending := pending.Path

	// Credentials that cannot be obtained also keep the record pending.
	f2 := newFixture(t)
	s.SetUnavailable(false)
	r2, _, _ := build(t, f2.completed())
	if err := newUploader(t, s, f2.stateDir, creds{err: errors.New("sts unavailable")}).Store(ctx, r2); !errors.As(err, &pending) {
		t.Errorf("credential failure: got %v, want a pending-upload error", err)
	}

	// The next apply uploads it with its original run ID, marked late.
	keys, err := newUploader(t, s, f.stateDir, creds{}).UploadPending(ctx)
	if err != nil {
		t.Fatal(err)
	}
	key := "records/lab1/2026/10/" + runID + ".json"
	if len(keys) != 1 || keys[0] != key {
		t.Fatalf("uploaded: %v", keys)
	}
	var doc map[string]any
	if err := json.Unmarshal(s.Latest("officina-evidence", key).Body, &doc); err != nil {
		t.Fatal(err)
	}
	h := obj(doc, "header")
	if doc["recordId"] != runID || h["uploadedLate"] != true || h["startedAt"] != "2026-10-29T08:00:00Z" {
		t.Errorf("late record: id %v, header %v", doc["recordId"], h)
	}
	if err := schemas.ValidateJSON("evidence-record", s.Latest("officina-evidence", key).Body); err != nil {
		t.Errorf("late record: %v", err)
	}
	if _, err := os.Stat(firstPending); !os.IsNotExist(err) {
		t.Errorf("pending file kept after the late upload: %v", err)
	}
	if keys, err := newUploader(t, s, f.stateDir, creds{}).UploadPending(ctx); err != nil || len(keys) != 0 {
		t.Errorf("second late upload: %v %v", keys, err)
	}
}

func TestAbortedRecordIsStoredOrPending(t *testing.T) {
	f := newFixture(t)
	s := fakes3.New(t)
	s.CreateBucket("officina-evidence")
	r, _, _ := build(t, f.aborted(3, 8, "critical finding in a mirrored image"))
	if err := newUploader(t, s, f.stateDir, creds{}).Store(context.Background(), r); err != nil {
		t.Fatalf("aborted record with a reachable bucket: %v", err)
	}
	if s.Latest("officina-evidence", r.ObjectKey()) == nil {
		t.Error("aborted record not stored")
	}

	// Before the bucket exists the aborted record stays pending.
	f2 := newFixture(t)
	empty := fakes3.New(t)
	r2, _, _ := build(t, f2.aborted(1, 4, "stage 1 failed on node2"))
	var pending *evidence.PendingError
	if err := newUploader(t, empty, f2.stateDir, creds{}).Store(context.Background(), r2); !errors.As(err, &pending) {
		t.Errorf("missing bucket: got %v, want a pending-upload error", err)
	}
}
