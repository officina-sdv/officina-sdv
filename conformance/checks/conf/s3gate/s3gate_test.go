// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package s3gate

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// fakeStore keeps one locked version; broken lets one path remove it.
type fakeStore struct {
	removed bool
	broken  string // method+query that succeeds and removes the version
}

func (f *fakeStore) Do(_ context.Context, method, _, key string, q url.Values, _ http.Header, _ []byte) (*labkit.S3Response, error) {
	sig := method
	for k := range q {
		sig += " " + k
	}
	switch {
	case f.broken != "" && strings.HasPrefix(sig, f.broken):
		f.removed = true
		return &labkit.S3Response{Status: 204}, nil
	case method == http.MethodPost && q.Has("uploads"):
		return &labkit.S3Response{Status: 200, Body: []byte("<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>")}, nil
	case method == http.MethodPut && q.Has("partNumber"), method == http.MethodPost && q.Has("uploadId"):
		return &labkit.S3Response{Status: 200, Header: http.Header{"Etag": {`"e"`}}}, nil
	case method == http.MethodPut && q.Has("lifecycle"), method == http.MethodDelete && q.Has("lifecycle"):
		return &labkit.S3Response{Status: 200}, nil
	}
	_ = key
	return nil, &labkit.S3Error{Status: 403, Code: "AccessDenied"}
}

func (f *fakeStore) Get(context.Context, string, string, string) (labkit.ObjectState, error) {
	if f.removed {
		return labkit.ObjectState{}, &labkit.S3Error{Status: 404, Code: "NoSuchVersion"}
	}
	return labkit.ObjectState{ETag: "v1", RetainUntil: "2026-11-02T00:00:00Z", Body: []byte("x")}, nil
}

type fakeSource struct {
	results map[string]string
	stores  map[string]Store
}

func (f *fakeSource) Subset() ([]string, error) { return ReadSubset("../../../..") }
func (f *fakeSource) RunSubset(_ context.Context, tests []string) (map[string]string, error) {
	out := map[string]string{}
	for _, t := range tests {
		out[t] = "passed"
	}
	for k, v := range f.results {
		out[k] = v
	}
	return out, nil
}
func (f *fakeSource) LockedObject(context.Context) (string, string, error) {
	return "smoke/01M6-s3-gate", "v1", nil
}
func (f *fakeSource) Principals(context.Context) (map[string]Store, error) { return f.stores, nil }
func (f *fakeSource) DeployerRunning(context.Context) (bool, error)        { return false, nil }
func (f *fakeSource) Sweep(context.Context) ([]string, []string, error)    { return nil, nil, nil }

func newFake() *fakeSource {
	return &fakeSource{stores: map[string]Store{"s3-user": &fakeStore{}, "officina-rgw-admin": &fakeStore{}}}
}

func TestLockedVersionSurvivesEveryPath(t *testing.T) {
	rep, err := Evaluate(context.Background(), newFake())
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	if a := rep.Details["attempts"].([]Attempt); len(a) != 12 {
		t.Errorf("attempts = %d", len(a))
	}
}

func TestGateFailures(t *testing.T) {
	t.Run("failed test", func(t *testing.T) {
		src := newFake()
		src.results = map[string]string{"s3tests/functional/test_s3.py::test_object_lock_put_obj_retention_shorten_period": "failed"}
		rep, _ := Evaluate(context.Background(), src)
		if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "shorten_period: \"failed\"") {
			t.Errorf("verdict %s, %v", rep.Verdict, rep.Observations)
		}
	})
	t.Run("admin removes a version", func(t *testing.T) {
		src := newFake()
		src.stores["officina-rgw-admin"] = &fakeStore{broken: "DELETE versionId"}
		rep, _ := Evaluate(context.Background(), src)
		obs := strings.Join(rep.Observations, "\n")
		if rep.Verdict != checks.Fail || !strings.Contains(obs, "officina-rgw-admin: version delete was accepted") || !strings.Contains(obs, "did not survive") {
			t.Errorf("verdict %s, %v", rep.Verdict, rep.Observations)
		}
	})
}

func TestSubsetAndJUnit(t *testing.T) {
	tests, err := ReadSubset("../../../..")
	if err != nil || len(tests) < 10 {
		t.Fatalf("subset %v, err %v", tests, err)
	}
	for _, x := range tests {
		if !strings.HasPrefix(x, "s3tests/functional/test_s3.py::test_") {
			t.Errorf("node ID %q", x)
		}
	}
	got, err := ParseJUnit([]byte(`<testsuites><testsuite><testcase classname="s3tests.functional.test_s3" name="test_a"/>` +
		`<testcase classname="s3tests.functional.test_s3" name="test_b"><failure message="x"/></testcase>` +
		`<testcase classname="s3tests.functional.test_s3" name="test_c"><skipped/></testcase></testsuite></testsuites>`))
	if err != nil || got["s3tests/functional/test_s3.py::test_a"] != "passed" || got["s3tests/functional/test_s3.py::test_b"] != "failed" ||
		got["s3tests/functional/test_s3.py::test_c"] != "skipped" {
		t.Errorf("junit %v, err %v", got, err)
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}
