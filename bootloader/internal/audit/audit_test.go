// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/s3sts"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/schemas"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/testsupport/fakes3"
)

const (
	runID      = "01JBQ5X3Z9K8M2N4P6R7T0V1W2"
	accessKey  = "EVIDENCEWRITERKEY"
	secretKey  = "evidence-writer-secret-5e4d3c"
	sessionTok = "evidence-writer-session-7f6e5d"
)

var now = time.Date(2026, 10, 30, 9, 15, 0, 0, time.UTC)

// creds is a fixed credential source for the evidence-writer role.
type creds struct{ err error }

func (c creds) Retrieve(context.Context) (s3sts.Credentials, error) {
	if c.err != nil {
		return s3sts.Credentials{}, c.err
	}
	return s3sts.Credentials{AccessKeyID: accessKey, SecretAccessKey: secretKey, SessionToken: sessionTok, Expiration: now.Add(time.Hour)}, nil
}

// evidenceWriterPolicy enforces the evidence-writer permissions on
// officina-audit: PutObject on audit/deployer/*, and PutObjectRetention on the
// same prefix only when grantRetention is true. RGW checks
// PutObjectRetention whenever the retention headers are present.
func evidenceWriterPolicy(grantRetention bool) func(fakes3.Request) error {
	return func(r fakes3.Request) error {
		if r.Bucket != "officina-audit" {
			return nil
		}
		if r.Method != http.MethodPut {
			return fmt.Errorf("%s not allowed", r.Method)
		}
		if !strings.HasPrefix(r.Key, "audit/deployer/") {
			return fmt.Errorf("PutObject not allowed on %s", r.Key)
		}
		hasRetention := r.Header.Get("X-Amz-Object-Lock-Mode") != "" || r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date") != ""
		if hasRetention && !grantRetention {
			return errors.New("PutObjectRetention not granted")
		}
		return nil
	}
}

func newWriter(t *testing.T, s *fakes3.Server, src s3sts.CredentialSource) (*audit.Writer, string) {
	t.Helper()
	dir := t.TempDir()
	return &audit.Writer{
		Endpoint:      s.URL,
		Bucket:        "officina-audit",
		Credentials:   src,
		StateDir:      dir,
		RetentionDays: 1095,
		HTTPClient:    s.Client(),
		Now:           func() time.Time { return now },
	}, dir
}

func unverifiedRun(op string) audit.Run {
	return audit.Run{
		ID:        runID,
		Operation: op,
		Target:    "lab1",
		Operator:  audit.Operator{Username: "jdoe", Verified: false, OSUser: "officina", DeclaredName: "jdoe"},
	}
}

func validate(t *testing.T, e audit.Event) map[string]any {
	t.Helper()
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.ValidateJSON("audit-event", data); err != nil {
		t.Fatalf("event %s: %v", data, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func who(doc map[string]any) map[string]any {
	w, _ := doc["who"].(map[string]any)
	return w
}

func action(doc map[string]any) string {
	w, _ := doc["what"].(map[string]any)
	s, _ := w["action"].(string)
	return s
}

func TestOperations(t *testing.T) {
	want := []string{"plan", "apply", "destroy", "versions", "smoke", "recover-unseal-key", "break-glass", "alerts-ack", "login"}
	got := audit.Operations()
	if !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))) {
		t.Fatalf("operations: %v, want %v", got, want)
	}
	if _, err := unverifiedRun("upgrade").Start(now); err == nil {
		t.Error("unknown operation accepted")
	}
}

func TestStartAndEndEventPerRun(t *testing.T) {
	for _, op := range audit.Operations() {
		t.Run(op, func(t *testing.T) {
			r := unverifiedRun(op)
			start, err := r.Start(now)
			if err != nil {
				t.Fatal(err)
			}
			end := r.End(now.Add(time.Minute), audit.ResultSuccess)
			for _, e := range []audit.Event{start, end} {
				doc := validate(t, e)
				if doc["source"] != "deployer" || action(doc) != "deployer."+op {
					t.Errorf("event: %v", doc)
				}
				w := who(doc)
				if w["verified"] != false || w["osUser"] != "officina" || w["declaredName"] != "jdoe" || w["username"] != "jdoe" {
					t.Errorf("who: %v", w)
				}
				if _, ok := w["breakGlass"]; ok && w["breakGlass"] != false {
					t.Errorf("bootstrap run marked break-glass: %v", w)
				}
				if _, ok := w["reason"]; ok {
					t.Errorf("reason without --unverified-identity: %v", w)
				}
				details, _ := doc["what"].(map[string]any)["details"].(map[string]any)
				if details["runId"] != runID {
					t.Errorf("details: %v", details)
				}
			}
			if start.ID == end.ID {
				t.Error("start and end share an id")
			}
			if validate(t, end)["result"] != "success" {
				t.Error("end result")
			}
		})
	}
	failed := validate(t, unverifiedRun("apply").End(now, audit.ResultFailure))
	if failed["result"] != "failure" {
		t.Errorf("failed run: %v", failed)
	}
}

func TestUnverifiedIdentityRun(t *testing.T) {
	r := unverifiedRun("apply")
	r.UnverifiedIdentity = true
	r.Operator.Reason = "identity provider down during the outage of the storage network"

	start, err := r.Start(now)
	if err != nil {
		t.Fatal(err)
	}
	events := []audit.Event{start, r.UnverifiedIdentityEvent(now, true), r.End(now.Add(time.Minute), audit.ResultSuccess)}
	unverified := 0
	for _, e := range events {
		doc := validate(t, e)
		w := who(doc)
		if w["reason"] != r.Operator.Reason || w["breakGlass"] != true || w["verified"] != false {
			t.Errorf("every event of the run must carry the reason and breakGlass: %v", w)
		}
		if action(doc) == "deployer.unverified-identity" {
			unverified++
			if doc["result"] != "success" {
				t.Errorf("accepted option: result %v", doc["result"])
			}
		}
	}
	if unverified != 1 {
		t.Errorf("deployer.unverified-identity events: %d, want 1", unverified)
	}

	denied := validate(t, r.UnverifiedIdentityEvent(now, false))
	if action(denied) != "deployer.unverified-identity" || denied["result"] != "denied" {
		t.Errorf("refused option: %v", denied)
	}
}

var keyPattern = regexp.MustCompile(`^audit/deployer/2026/10/30/[0-9A-HJKMNP-TV-Z]{26}\.ndjson$`)

func TestUploadBatch(t *testing.T) {
	s := fakes3.New(t)
	s.CreateBucket("officina-audit")
	s.Policy = evidenceWriterPolicy(true)
	w, dir := newWriter(t, s, creds{})
	r := unverifiedRun("plan")
	start, err := r.Start(now)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(context.Background(), []audit.Event{start, r.End(now, audit.ResultSuccess)}); err != nil {
		t.Fatal(err)
	}

	keys := s.Keys("officina-audit", "")
	if len(keys) != 1 || !keyPattern.MatchString(keys[0]) {
		t.Fatalf("keys: %v", keys)
	}
	o := s.Latest("officina-audit", keys[0])
	lines := strings.Split(strings.TrimSpace(string(o.Body)), "\n")
	if len(lines) != 2 {
		t.Fatalf("batch lines: %d", len(lines))
	}
	for _, l := range lines {
		if err := schemas.ValidateJSON("audit-event", []byte(l)); err != nil {
			t.Errorf("line %s: %v", l, err)
		}
	}
	if o.LockMode != "COMPLIANCE" || !o.RetainUntil.Equal(now.AddDate(0, 0, 1095)) {
		t.Errorf("retention: %s until %v", o.LockMode, o.RetainUntil)
	}
	puts := s.Writes()
	if len(puts) != 1 {
		t.Fatalf("writes: %+v", puts)
	}
	if puts[0].Header.Get("Content-MD5") == "" {
		t.Error("upload without Content-MD5")
	}
	if puts[0].AccessKey != accessKey {
		t.Errorf("upload signed with %q, want the evidence-writer credentials", puts[0].AccessKey)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, audit.SpoolDir)); len(entries) != 0 {
		t.Errorf("spool not empty after a stored batch: %v", entries)
	}
	for _, req := range s.Requests() {
		if bytes.Contains(req.Body, []byte(secretKey)) || bytes.Contains(req.Body, []byte(sessionTok)) {
			t.Error("a request body carries a credential")
		}
	}
}

func TestSpoolWhenUnreachableAndFlushLater(t *testing.T) {
	s := fakes3.New(t)
	s.CreateBucket("officina-audit")
	s.Policy = evidenceWriterPolicy(true)
	s.SetUnavailable(true)
	w, dir := newWriter(t, s, creds{})
	ctx := context.Background()
	r := unverifiedRun("apply")
	start, err := r.Start(now)
	if err != nil {
		t.Fatal(err)
	}

	err = w.Write(ctx, []audit.Event{start})
	var spooled *audit.SpooledError
	if !errors.As(err, &spooled) {
		t.Fatalf("unreachable bucket: got %v, want a spooled error", err)
	}
	if !strings.HasPrefix(spooled.Path, filepath.Join(dir, audit.SpoolDir)+string(filepath.Separator)) {
		t.Errorf("spool path %s is not under %s", spooled.Path, filepath.Join(dir, audit.SpoolDir))
	}
	data, err := os.ReadFile(spooled.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.ValidateJSON("audit-event", bytes.TrimSpace(data)); err != nil {
		t.Errorf("spooled event: %v", err)
	}
	for _, secret := range []string{secretKey, sessionTok} {
		if bytes.Contains(data, []byte(secret)) {
			t.Error("spool holds a credential")
		}
	}

	// A credential failure also spools.
	w2, _ := newWriter(t, s, creds{err: errors.New("sts unavailable")})
	s.SetUnavailable(false)
	if err := w2.Write(ctx, []audit.Event{r.End(now, audit.ResultFailure)}); !errors.As(err, &spooled) {
		t.Errorf("credential failure: got %v, want a spooled error", err)
	}

	n, err := w.Flush(ctx)
	if err != nil || n != 1 {
		t.Fatalf("flush: %d %v", n, err)
	}
	keys := s.Keys("officina-audit", "audit/deployer/")
	if len(keys) != 1 {
		t.Fatalf("keys after flush: %v", keys)
	}
	if got := s.Latest("officina-audit", keys[0]); !bytes.Equal(bytes.TrimSpace(got.Body), bytes.TrimSpace(data)) {
		t.Errorf("flushed batch differs from the spooled one")
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, audit.SpoolDir)); len(entries) != 0 {
		t.Errorf("spool not emptied: %v", entries)
	}
	if n, err := w.Flush(ctx); err != nil || n != 0 {
		t.Errorf("second flush: %d %v", n, err)
	}
}

func TestPolicyWithoutRetentionGrantRefusesUpload(t *testing.T) {
	s := fakes3.New(t)
	s.CreateBucket("officina-audit")
	s.Policy = evidenceWriterPolicy(false)
	w, _ := newWriter(t, s, creds{})
	r := unverifiedRun("apply")
	start, err := r.Start(now)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(context.Background(), []audit.Event{start}); err == nil {
		t.Fatal("upload stored without PutObjectRetention on audit/deployer/*")
	}
	if keys := s.Keys("officina-audit", ""); len(keys) != 0 {
		t.Errorf("stored: %v", keys)
	}
	for _, req := range s.Requests() {
		if req.Method == http.MethodPut && req.Header.Get("X-Amz-Object-Lock-Mode") != "COMPLIANCE" {
			t.Errorf("upload without the retention headers: %+v", req.Header)
		}
	}
}
