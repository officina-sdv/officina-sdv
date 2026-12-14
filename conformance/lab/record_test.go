// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/schemas"
	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

const testRunID = "01JBQ5X7K3M8N9P0QRSTVWXYZ0"

var testTime = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)

func offlineResult(v checks.Verdict) checks.Result {
	return checks.Result{Name: "ci.spdx", Suite: checks.SuiteOffline, Verdict: v, StartedAt: testTime, EndedAt: testTime}
}

func localRecord() *Record {
	return &Record{
		APIVersion:  recordAPIVersion,
		Kind:        recordKind,
		RunID:       testRunID,
		Mode:        ModeExpectRed,
		GitRevision: strings.Repeat("a", 40),
		Runner: RunnerInfo{
			Binary: &BinaryInfo{
				GoVersion:   "go1.27.3",
				VCSRevision: strings.Repeat("a", 40),
				SHA256:      strings.Repeat("b", 64),
			},
			Operator: Operator{Username: "maintainer", Verified: false, OSUser: "maintainer"},
		},
		StartedAt: testTime,
		EndedAt:   testTime.Add(time.Minute),
		Verdict:   "pass",
		Suites:    []SuiteResult{{Suite: checks.SuiteOffline, Verdict: "pass", Checks: []checks.Result{offlineResult(checks.Fail)}}},
	}
}

func TestRecordValidatesAgainstSchema(t *testing.T) {
	rec := localRecord()
	if err := rec.Validate(); err != nil {
		t.Fatalf("local red run: %v", err)
	}
	data, _ := json.Marshal(rec)
	if err := schemas.ValidateJSON("conformance-run", data); err != nil {
		t.Fatalf("schema: %v", err)
	}
	if strings.Contains(string(data), "labName") {
		t.Fatal("local run carries a labName")
	}

	lab := localRecord()
	lab.Mode = ModeVerify
	lab.LabName = "lab1"
	lab.LabProfile, lab.LabTarget = "small", "servers"
	lab.DeployerDigest = "sha256:" + strings.Repeat("c", 64)
	lab.Runner = RunnerInfo{Image: "ghcr.io/officina-sdv/officina-conformance", Digest: "sha256:" + strings.Repeat("d", 64),
		Operator: Operator{Username: "jdoe", Verified: true}}
	lab.Suites = append(lab.Suites, SuiteResult{Suite: checks.SuiteSmoke, Verdict: "pass", Checks: []checks.Result{
		{Name: "smoke.cluster", Suite: checks.SuiteSmoke, Verdict: checks.Pass, StartedAt: testTime, EndedAt: testTime}}})
	lab.InstallEvidenceRecords = []string{"records/lab1/2026/10/" + testRunID + ".json"}
	lab.Artefacts = []Artefact{{Key: "conformance/lab1/2026/10/" + testRunID + "/log.txt", SHA256: strings.Repeat("e", 64)}}
	if err := lab.Validate(); err != nil {
		t.Fatalf("lab run: %v", err)
	}

	noDigest := *lab
	noDigest.DeployerDigest = ""
	if err := noDigest.Validate(); err == nil {
		t.Fatal("lab run with a smoke suite and no deployerDigest accepted")
	}
	dirty := localRecord()
	dirty.Runner.Binary.VCSModified = true
	if err := dirty.Validate(); err == nil {
		t.Fatal("runner from a modified checkout accepted")
	}
	badMode := localRecord()
	badMode.Mode = "red"
	if err := badMode.Validate(); err == nil {
		t.Fatal("unknown mode accepted")
	}
}

func fakeBuildInfo(rev string, modified bool) *debug.BuildInfo {
	return &debug.BuildInfo{GoVersion: "go1.27.3", Settings: []debug.BuildSetting{
		{Key: "vcs", Value: "git"},
		{Key: "vcs.revision", Value: rev},
		{Key: "vcs.modified", Value: fmt.Sprint(modified)},
	}}
}

func TestRunnerFromBuildInfo(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "runner")
	if err := os.WriteFile(exe, []byte("binary content"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("binary content"))
	rev := strings.Repeat("1", 40)
	b, err := binaryFromBuildInfo(fakeBuildInfo(rev, false), exe)
	if err != nil {
		t.Fatal(err)
	}
	if b.GoVersion != "go1.27.3" || b.VCSRevision != rev || b.VCSModified || b.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("unexpected binary info %+v", b)
	}
	if _, err := binaryFromBuildInfo(fakeBuildInfo(rev, true), exe); err == nil {
		t.Fatal("modified build accepted")
	}
	if _, err := binaryFromBuildInfo(&debug.BuildInfo{GoVersion: "go1.27.3"}, exe); err == nil {
		t.Fatal("build without VCS information accepted")
	}
}

func gitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.org", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func tempRepo(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	gitCmd(t, dir, "init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, dir, "add", "a.txt")
	gitCmd(t, dir, "commit", "-q", "-m", "first")
	return dir, gitCmd(t, dir, "rev-parse", "HEAD")
}

func TestDirtyCheckoutRefused(t *testing.T) {
	dir, head := tempRepo(t)
	if err := checkClean(dir, fakeBuildInfo(head, false)); err != nil {
		t.Fatalf("clean checkout refused: %v", err)
	}
	if err := checkClean(dir, fakeBuildInfo(head, true)); err == nil {
		t.Fatal("binary built from a modified checkout accepted")
	}
	if err := checkClean(dir, fakeBuildInfo(strings.Repeat("f", 40), false)); err == nil {
		t.Fatal("binary built from another revision accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "untracked.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkClean(dir, fakeBuildInfo(head, false)); err == nil {
		t.Fatal("checkout with an untracked file accepted")
	}
	_ = os.Remove(filepath.Join(dir, "untracked.txt"))
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkClean(dir, fakeBuildInfo(head, false)); err == nil {
		t.Fatal("checkout with a modified file accepted")
	}
}

func TestObjectKeys(t *testing.T) {
	if got, want := objectKey("lab1", testTime, testRunID), "conformance/lab1/2026/10/"+testRunID+".json"; got != want {
		t.Errorf("key: got %s, want %s", got, want)
	}
	if got, want := objectKey("", testTime, testRunID), "conformance/local/2026/10/"+testRunID+".json"; got != want {
		t.Errorf("local key: got %s, want %s", got, want)
	}
	if got, want := artefactKey("lab1", testTime, testRunID, "s3-tests.log"), "conformance/lab1/2026/10/"+testRunID+"/s3-tests.log"; got != want {
		t.Errorf("artefact key: got %s, want %s", got, want)
	}
}

// fakeS3 is an in-process object store that enforces a role policy and the
// conditional and object-lock headers.
type fakeS3 struct {
	mu       sync.Mutex
	objects  map[string][]byte
	headers  map[string]http.Header
	policies map[string][]statement // access key -> statements
	secrets  map[string]string      // access key -> secret key
	puts     int
}

type statement struct {
	actions []string
	prefix  string // bucket/key prefix
}

// conformanceWriterPolicy is the role policy of conformance-writer.
func conformanceWriterPolicy(withRetention bool) []statement {
	acts := []string{"s3:PutObject", "s3:GetObject"}
	if withRetention {
		acts = append(acts, "s3:PutObjectRetention")
	}
	return []statement{{actions: acts, prefix: "officina-evidence/conformance/"}}
}

func newFakeS3() *fakeS3 {
	return &fakeS3{objects: map[string][]byte{}, headers: map[string]http.Header{}, policies: map[string][]statement{}, secrets: map[string]string{}}
}

func (f *fakeS3) allowed(key, action, resource string) bool {
	for _, s := range f.policies[key] {
		if !strings.HasPrefix(resource, s.prefix) {
			continue
		}
		for _, a := range s.actions {
			if a == action {
				return true
			}
		}
	}
	return false
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	auth := r.Header.Get("Authorization")
	access := ""
	if i := strings.Index(auth, "Credential="); i >= 0 {
		access = strings.SplitN(auth[i+len("Credential="):], "/", 2)[0]
	}
	secret, ok := f.secrets[access]
	if !ok || !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
		http.Error(w, "InvalidAccessKeyId", http.StatusForbidden)
		return
	}
	body, _ := io.ReadAll(r.Body)
	if !verifySigV4(r, body, access, secret) {
		http.Error(w, "SignatureDoesNotMatch", http.StatusForbidden)
		return
	}
	resource := strings.TrimPrefix(r.URL.Path, "/")
	if r.Method != http.MethodPut {
		http.Error(w, "unsupported", http.StatusMethodNotAllowed)
		return
	}
	if !f.allowed(access, "s3:PutObject", resource) {
		http.Error(w, "AccessDenied", http.StatusForbidden)
		return
	}
	if r.Header.Get("x-amz-object-lock-mode") != "" || r.Header.Get("x-amz-object-lock-retain-until-date") != "" {
		if !f.allowed(access, "s3:PutObjectRetention", resource) {
			http.Error(w, "AccessDenied", http.StatusForbidden)
			return
		}
	}
	sum := sha256.Sum256(body)
	if r.Header.Get("x-amz-checksum-sha256") != base64.StdEncoding.EncodeToString(sum[:]) {
		http.Error(w, "BadDigest", http.StatusBadRequest)
		return
	}
	if r.Header.Get("If-None-Match") == "*" {
		if _, exists := f.objects[resource]; exists {
			http.Error(w, "PreconditionFailed", http.StatusPreconditionFailed)
			return
		}
	}
	f.objects[resource] = body
	f.headers[resource] = r.Header.Clone()
	f.puts++
	w.WriteHeader(http.StatusOK)
}

// verifySigV4 recomputes the signature with the request's signed headers.
func verifySigV4(r *http.Request, body []byte, access, secret string) bool {
	clone := r.Clone(context.Background())
	clone.Header.Del("Authorization")
	amzDate := r.Header.Get("X-Amz-Date")
	ts, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil {
		return false
	}
	clone.Host = r.Host
	want := sigV4Authorization(clone, body, Credentials{AccessKeyID: access, SecretAccessKey: secret, SessionToken: r.Header.Get("X-Amz-Security-Token")}, "us-east-1", ts)
	return want == r.Header.Get("Authorization")
}

type staticCreds struct{ c Credentials }

func (s staticCreds) Credentials(context.Context) (Credentials, error) { return s.c, nil }

func newTestStore(t *testing.T, endpoint string, state string) *Store {
	t.Helper()
	return &Store{
		StateDir:  state,
		Bucket:    "officina-evidence",
		Retention: 1095 * 24 * time.Hour,
		S3: &S3Client{
			Endpoint: endpoint,
			Region:   "us-east-1",
			Creds:    staticCreds{Credentials{AccessKeyID: "conformance-writer-key", SecretAccessKey: "s3cr3t", SessionToken: "session"}},
			HTTP:     &http.Client{Timeout: 5 * time.Second},
		},
		Now: func() time.Time { return testTime },
	}
}

func TestUploadWithLockHeaders(t *testing.T) {
	s3 := newFakeS3()
	s3.secrets["conformance-writer-key"] = "s3cr3t"
	s3.policies["conformance-writer-key"] = conformanceWriterPolicy(true)
	srv := httptest.NewServer(s3)
	defer srv.Close()

	store := newTestStore(t, srv.URL, t.TempDir())
	rec := localRecord()
	res, err := store.Save(context.Background(), rec, nil)
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if !res.Uploaded {
		t.Fatalf("not uploaded: %+v", res)
	}
	key := "officina-evidence/conformance/local/2026/10/" + testRunID + ".json"
	h, ok := s3.headers[key]
	if !ok {
		t.Fatalf("object %s not stored; have %v", key, s3.objects)
	}
	if h.Get("x-amz-object-lock-mode") != "COMPLIANCE" {
		t.Errorf("lock mode: %q", h.Get("x-amz-object-lock-mode"))
	}
	until, err := time.Parse(time.RFC3339, h.Get("x-amz-object-lock-retain-until-date"))
	if err != nil || !until.After(testTime.Add(1094*24*time.Hour)) {
		t.Errorf("retain-until: %q (%v)", h.Get("x-amz-object-lock-retain-until-date"), err)
	}
	if h.Get("If-None-Match") != "*" {
		t.Errorf("If-None-Match: %q", h.Get("If-None-Match"))
	}
	if h.Get("X-Amz-Security-Token") != "session" {
		t.Errorf("session token not sent")
	}
	if res.SHA256 == "" {
		t.Error("no checksum reported")
	}
	if _, err := os.Stat(filepath.Join(store.StateDir, testRunID+".json")); !os.IsNotExist(err) {
		t.Errorf("pending file left after a successful upload: %v", err)
	}

	// The same key cannot be written twice.
	if _, err := store.S3.PutObject(context.Background(), "officina-evidence", "conformance/local/2026/10/"+testRunID+".json", []byte("{}"), lockHeaders(testTime, store.Retention)); err == nil {
		t.Fatal("overwrite accepted")
	}

	// Without PutObjectRetention in the role policy the upload is refused.
	s3.policies["conformance-writer-key"] = conformanceWriterPolicy(false)
	rec2 := localRecord()
	rec2.RunID = "01JBQ5X7K3M8N9P0QRSTVWXYZ1"
	res2, err := store.Save(context.Background(), rec2, nil)
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if res2.Uploaded {
		t.Fatal("upload with retention headers accepted without PutObjectRetention")
	}
	if _, err := os.Stat(res2.PendingPath); err != nil {
		t.Fatalf("refused record not kept pending: %v", err)
	}
}

func TestCredentialsFromSTS(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("projected-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var got url.Values
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = r.Form
		fmt.Fprint(w, `<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>`+
			`<AccessKeyId>AK</AccessKeyId><SecretAccessKey>SK</SecretAccessKey><SessionToken>ST</SessionToken>`+
			`<Expiration>2026-10-30T13:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`)
	}))
	defer sts.Close()
	src := &WebIdentitySTS{Endpoint: sts.URL, Role: "conformance-writer", TokenFile: tokenFile, Duration: time.Hour, HTTP: sts.Client()}
	c, err := src.Credentials(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if c.AccessKeyID != "AK" || c.SecretAccessKey != "SK" || c.SessionToken != "ST" {
		t.Fatalf("credentials: %+v", c)
	}
	if got.Get("Action") != "AssumeRoleWithWebIdentity" || got.Get("WebIdentityToken") != "projected-token" ||
		!strings.HasSuffix(got.Get("RoleArn"), "role/conformance-writer") || got.Get("DurationSeconds") != "3600" {
		t.Fatalf("request: %v", got)
	}
	src.Duration = 2 * time.Hour
	if _, err := src.Credentials(context.Background()); err == nil {
		t.Fatal("duration above 3600 s accepted")
	}
}

func closedEndpoint(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return "http://" + addr
}

func TestUnreachableBucketKeepsPending(t *testing.T) {
	state := t.TempDir()
	store := newTestStore(t, closedEndpoint(t), state)
	art := filepath.Join(t.TempDir(), "T-go-test.json")
	if err := os.WriteFile(art, []byte(`{"Action":"fail"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := localRecord()
	res, err := store.Save(context.Background(), rec, []string{art})
	if err != nil {
		t.Fatal(err)
	}
	if res.Uploaded {
		t.Fatal("reported uploaded with an unreachable bucket")
	}
	pending := filepath.Join(state, testRunID+".json")
	data, err := os.ReadFile(pending)
	if err != nil {
		t.Fatalf("pending record: %v", err)
	}
	sumFile, err := os.ReadFile(pending + ".sha256")
	if err != nil {
		t.Fatalf("checksum file: %v", err)
	}
	sum := sha256.Sum256(data)
	if !strings.HasPrefix(string(sumFile), hex.EncodeToString(sum[:])) || res.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("checksum file %q does not match the record", sumFile)
	}
	if len(rec.Artefacts) != 1 || !strings.HasSuffix(rec.Artefacts[0].Key, testRunID+"/T-go-test.json") {
		t.Fatalf("artefact not recorded: %+v", rec.Artefacts)
	}

	// A later upload sends the pending file unchanged.
	s3 := newFakeS3()
	s3.secrets["conformance-writer-key"] = "s3cr3t"
	s3.policies["conformance-writer-key"] = conformanceWriterPolicy(true)
	srv := httptest.NewServer(s3)
	defer srv.Close()
	store.S3.Endpoint = srv.URL
	results, errs := store.UploadPending(context.Background())
	if len(errs) != 0 || len(results) != 1 {
		t.Fatalf("upload-pending: %v %v", results, errs)
	}
	stored := s3.objects["officina-evidence/conformance/local/2026/10/"+testRunID+".json"]
	if string(stored) != string(data) {
		t.Fatal("pending record changed on upload")
	}
	if _, ok := s3.objects["officina-evidence/"+rec.Artefacts[0].Key]; !ok {
		t.Fatal("artefact not uploaded")
	}
	if results[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("checksum not reported")
	}
	if _, err := os.Stat(pending); !os.IsNotExist(err) {
		t.Fatal("pending file kept after upload")
	}

	// A pending file whose content no longer matches its checksum is refused.
	rec3 := localRecord()
	rec3.RunID = "01JBQ5X7K3M8N9P0QRSTVWXYZ2"
	store.S3.Endpoint = closedEndpoint(t)
	res3, _ := store.Save(context.Background(), rec3, nil)
	if err := os.WriteFile(res3.PendingPath, []byte(`{"tampered":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store.S3.Endpoint = srv.URL
	results, errs = store.UploadPending(context.Background())
	if len(errs) != 1 || len(results) != 0 {
		t.Fatalf("tampered pending file uploaded: %v %v", results, errs)
	}
	if _, err := os.Stat(res3.PendingPath); err != nil {
		t.Fatal("tampered pending file removed")
	}
}
