// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package evidenceworm

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

var clock = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

type version struct {
	id     string
	body   string
	until  time.Time
	marker bool
	at     time.Time
}

// fakeStore is a versioned bucket with COMPLIANCE object lock.
type fakeStore struct {
	objects    map[string][]*version // key -> versions, oldest first
	seq        int
	versioning string
	lock       labkit.ObjectLock
	noLock     bool // versions are not protected (a broken bucket)
	denyDelete bool // the principal may not delete (rights proof fails)
	puts       []string
}

func newStore() *fakeStore {
	return &fakeStore{objects: map[string][]*version{}, versioning: "Enabled", lock: labkit.ObjectLock{Enabled: "Enabled", Mode: "COMPLIANCE", Days: 1095}}
}

func denied(op string) error { return &labkit.S3Error{Status: 403, Code: "AccessDenied", Op: op} }

func (f *fakeStore) add(key string, v *version) *version {
	f.seq++
	v.id = fmt.Sprintf("v%d", f.seq)
	if v.at.IsZero() {
		v.at = clock
	}
	f.objects[key] = append(f.objects[key], v)
	return v
}

func (f *fakeStore) BucketVersioning(context.Context, string) (string, error) {
	return f.versioning, nil
}
func (f *fakeStore) ObjectLockConfiguration(context.Context, string) (labkit.ObjectLock, error) {
	return f.lock, nil
}

func (f *fakeStore) ListVersions(_ context.Context, _, prefix string) ([]labkit.Version, error) {
	var out []labkit.Version
	for k, vs := range f.objects {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		for i, v := range vs {
			out = append(out, labkit.Version{Key: k, VersionID: v.id, LastModified: v.at, IsLatest: i == len(vs)-1, DeleteMarker: v.marker})
		}
	}
	return out, nil
}

func (f *fakeStore) current(key string) *version {
	vs := f.objects[key]
	if len(vs) == 0 {
		return nil
	}
	return vs[len(vs)-1]
}

func (f *fakeStore) Put(_ context.Context, _, key string, body []byte, h http.Header) (string, error) {
	f.puts = append(f.puts, key)
	if h.Get("If-None-Match") == "*" {
		if c := f.current(key); c != nil && !c.marker {
			return "", &labkit.S3Error{Status: 412, Code: "PreconditionFailed", Op: "put " + key}
		}
	}
	until, _ := time.Parse(time.RFC3339, h.Get("x-amz-object-lock-retain-until-date"))
	return f.add(key, &version{body: string(body), until: until}).id, nil
}

func (f *fakeStore) find(key, id string) (int, *version) {
	for i, v := range f.objects[key] {
		if v.id == id {
			return i, v
		}
	}
	return -1, nil
}

func (f *fakeStore) Get(_ context.Context, _, key, id string) (labkit.ObjectState, error) {
	v := f.current(key)
	if id != "" {
		_, v = f.find(key, id)
	}
	if v == nil || v.marker {
		return labkit.ObjectState{}, &labkit.S3Error{Status: 404, Code: "NoSuchKey", Op: "get " + key}
	}
	return labkit.ObjectState{ETag: v.id, Checksum: "c-" + v.body, RetainUntil: v.until.Format(time.RFC3339), Body: []byte(v.body)}, nil
}

func (f *fakeStore) Delete(_ context.Context, _, key, id string, _ bool) (string, error) {
	if f.denyDelete {
		return "", denied("delete " + key)
	}
	if id == "" {
		return f.add(key, &version{marker: true}).id, nil
	}
	i, v := f.find(key, id)
	if v == nil {
		return "", &labkit.S3Error{Status: 404, Code: "NoSuchVersion"}
	}
	if !v.marker && !f.noLock && v.until.After(clock) {
		return "", denied("delete version " + id)
	}
	f.objects[key] = append(f.objects[key][:i], f.objects[key][i+1:]...)
	return "", nil
}

func (f *fakeStore) PutRetention(_ context.Context, _, key, id, _ string, until time.Time) error {
	_, v := f.find(key, id)
	if v == nil {
		return &labkit.S3Error{Status: 404, Code: "NoSuchVersion"}
	}
	if until.Before(v.until) && !f.noLock {
		return denied("shorten retention")
	}
	v.until = until
	return nil
}

func input(inApply bool) Input {
	return Input{Lab: "lab1", RunID: "01M6RUN", RetentionDays: 1095, InApply: inApply, Now: func() time.Time { return clock }}
}

func withRecord(f *fakeStore) string {
	f.add("records/lab1/2026/10/01M5OLD.json", &version{body: "old", until: clock.AddDate(3, 0, 0), at: clock.Add(-48 * time.Hour)})
	return f.add("records/lab1/2026/11/01M6NEW.json", &version{body: "new", until: clock.AddDate(3, 0, 0), at: clock.Add(-time.Hour)}).id
}

func stores(f *fakeStore) *Stores { return &Stores{Settings: f, Writer: f, Probe: f} }

func TestLockedBucketsPass(t *testing.T) {
	f := newStore()
	recVersion := withRecord(f)
	rep, err := Evaluate(context.Background(), stores(f), input(false))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	rec := rep.Details["record"].(RecordDetail)
	if rec.Key != "records/lab1/2026/11/01M6NEW.json" || rec.VersionID != recVersion || rec.Source != SourceThisRun {
		t.Errorf("record = %+v", rec)
	}
	attempts := rep.Details["attempts"].([]Attempt)
	if len(attempts) != 8 {
		t.Errorf("attempts = %+v, want 4 per key", attempts)
	}
	for _, a := range attempts {
		if !a.Refused || !a.RefusedByLock {
			t.Errorf("attempt %+v", a)
		}
	}
	if m := rep.Details["markersRemoved"].([]string); len(m) != 2 {
		t.Errorf("markersRemoved = %v", m)
	}
	if c := f.current("records/lab1/2026/11/01M6NEW.json"); c.marker || c.id != recVersion {
		t.Errorf("record is not current again: %+v", c)
	}
	for _, k := range f.puts {
		if strings.HasPrefix(k, "records/") && len(f.objects[k]) != 1 {
			t.Errorf("a version was added to %s", k)
		}
	}
}

func TestFirstInstallInsideApply(t *testing.T) {
	rep, err := Evaluate(context.Background(), stores(newStore()), input(true))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Pass || rep.Details["record"].(RecordDetail).NotApplicable != NotApplicableFirstInstall {
		t.Errorf("verdict %s, record %+v, %v", rep.Verdict, rep.Details["record"], rep.Observations)
	}
}

func TestNoRecordOutsideApplyFails(t *testing.T) {
	rep, err := Evaluate(context.Background(), stores(newStore()), input(false))
	if err != nil || rep.Verdict != checks.Fail {
		t.Errorf("verdict %s, err %v", rep.Verdict, err)
	}
}

func TestUnlockedBucketFails(t *testing.T) {
	f := newStore()
	withRecord(f)
	f.noLock = true
	f.lock = labkit.ObjectLock{Enabled: "Enabled", Mode: "GOVERNANCE", Days: 1}
	rep, err := Evaluate(context.Background(), stores(f), input(false))
	if err != nil {
		t.Fatal(err)
	}
	obs := strings.Join(rep.Observations, "\n")
	if rep.Verdict != checks.Fail || !strings.Contains(obs, "GOVERNANCE") || !strings.Contains(obs, "DeleteObject version on smoke/01M6RUN") {
		t.Errorf("verdict %s, observations %v", rep.Verdict, rep.Observations)
	}
}

func TestVersioningSuspendedFails(t *testing.T) {
	f := newStore()
	withRecord(f)
	f.versioning = "Suspended"
	rep, _ := Evaluate(context.Background(), stores(f), input(false))
	if rep.Verdict != checks.Fail {
		t.Errorf("verdict %s, want fail", rep.Verdict)
	}
}

func TestFailedRightsProofIsAnError(t *testing.T) {
	f := newStore()
	withRecord(f)
	f.denyDelete = true
	res := checks.Execute(context.Background(), checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: func(ctx context.Context, _ *checks.Env) (checks.Report, error) {
		return Evaluate(ctx, stores(f), input(false))
	}}, nil)
	if res.Verdict != checks.Error {
		t.Errorf("verdict %s, want error", res.Verdict)
	}
}

func TestCurrentDeleteMarkerOnRecordFails(t *testing.T) {
	f := newStore()
	withRecord(f)
	f.add("records/lab1/2026/09/01M4X.json", &version{body: "x", until: clock.AddDate(1, 0, 0)})
	f.add("records/lab1/2026/09/01M4X.json", &version{marker: true})
	rep, err := Evaluate(context.Background(), stores(f), input(false))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "01M4X.json has a delete marker") {
		t.Errorf("verdict %s, observations %v", rep.Verdict, rep.Observations)
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}
