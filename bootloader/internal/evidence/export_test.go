// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package evidence_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/s3sts"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/testsupport/fakes3"
)

const (
	exportFixtures = "../../../conformance/testdata/export"
	fixtureRoot    = "officina-export-lab1-01JBQ8E0F1G2H3J4K5M6N7P8Q9"
	exportRunID    = "01JBQ8E0F1G2H3J4K5M6N7P8Q9"
)

type exportCreds struct{}

func (exportCreds) Retrieve(context.Context) (s3sts.Credentials, error) {
	return s3sts.Credentials{AccessKeyID: "AKIDEXPORTREADER", SecretAccessKey: "s", Expiration: time.Now().Add(time.Hour)}, nil
}

func listing(t *testing.T, dir string) []evidence.ListedVersion {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "store-listing.json")) //nolint:gosec // fixture
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Versions []evidence.ListedVersion `json:"versions"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Versions
}

// The verification compares the export with a fresh listing of the store:
// every version present, every file matching the manifest and the store.
func TestVerifyExportFixtures(t *testing.T) {
	now := time.Date(2026, 10, 29, 12, 5, 0, 0, time.UTC)
	for _, tc := range []struct {
		name                string
		missing, mismatched bool
	}{
		{"complete", false, false},
		{"delete-marker", false, false},
		{"with-conformance", false, false},
		{"missing-version", true, false},
		{"checksum-mismatch", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(exportFixtures, tc.name)
			v, err := evidence.VerifyExport(evidence.DirTarget{Root: dir}, fixtureRoot, listing(t, dir), now)
			if err != nil {
				t.Fatal(err)
			}
			if (len(v.Missing) > 0) != tc.missing || (len(v.Mismatched) > 0) != tc.mismatched {
				t.Errorf("verification %+v", v)
			}
			if v.VerifiedAt != "2026-10-29T12:05:00Z" || v.Complete() == (tc.missing || tc.mismatched) {
				t.Errorf("verification %+v", v)
			}
		})
	}
}

// labStore holds the two buckets of a lab with every kind of entry.
func labStore(t *testing.T) (*fakes3.Server, *s3sts.Client, time.Time) {
	t.Helper()
	s := fakes3.New(t)
	s.CreateBucket(evidence.Bucket)
	s.CreateBucket("officina-audit")
	c := &s3sts.Client{Endpoint: s.URL, Credentials: exportCreds{}}
	until := time.Date(2029, 10, 29, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	put := func(bucket, key, body string) {
		if _, err := c.PutObject(ctx, bucket, key, []byte(body), s3sts.LockHeaders(until)); err != nil {
			t.Fatal(err)
		}
	}
	put(evidence.Bucket, "records/lab1/2026/10/01JBQ5X3Z9K8M2N4P6R7T0V1W2.json", `{"record": 1}`)
	put(evidence.Bucket, "conformance/local/2026/11/01M6RUN.json", `{"run": 1}`)
	put(evidence.Bucket, "smoke/01JBQ5X3Z9K8M2N4P6R7T0V1W2", "probe v1")
	put(evidence.Bucket, "smoke/01JBQ5X3Z9K8M2N4P6R7T0V1W2", "probe v2")
	if _, err := c.Do(ctx, http.MethodDelete, evidence.Bucket, "smoke/01JBQ5X3Z9K8M2N4P6R7T0V1W2", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	put("officina-audit", "audit/deployer/2026/10/29/01JBQ7A0B1C2D3E4F5G6H7J8K9.ndjson", `{"action":"deployer.run-start"}`+"\n")
	return s, c, until
}

func exporter(c *s3sts.Client, target evidence.ExportTarget) *evidence.Exporter {
	return &evidence.Exporter{Source: &evidence.StoreSource{Client: c}, Target: target, Lab: "lab1", RunID: exportRunID,
		Operator: "jdoe", SigningPublicKey: "-----BEGIN PUBLIC KEY-----\nkey\n-----END PUBLIC KEY-----\n",
		Now: func() time.Time { return time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC) }}
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Every object version and delete marker of both buckets is exported with
// its metadata; the manifest lists every file except itself; export.json
// counts buckets and prefixes.
func TestExportToADirectory(t *testing.T) {
	_, c, until := labStore(t)
	dir := t.TempDir()
	e := exporter(c, evidence.DirTarget{Root: dir})
	ctx := context.Background()
	res, err := e.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "officina-export-lab1-"+exportRunID)
	if res.Root != "officina-export-lab1-"+exportRunID {
		t.Errorf("root %s", res.Root)
	}
	versions, err := e.Source.ListVersions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 6 {
		t.Fatalf("store lists %d versions, want 6 (with one delete marker)", len(versions))
	}
	var markers int
	for _, v := range versions {
		vdir := filepath.Join(root, map[string]string{evidence.Bucket: "evidence", "officina-audit": "audit"}[v.Bucket], v.Key, v.VersionID)
		meta, err := os.ReadFile(filepath.Join(vdir, "metadata.json")) //nolint:gosec // test export
		if err != nil {
			t.Fatalf("%s@%s: %v", v.Key, v.VersionID, err)
		}
		var m map[string]any
		if err := json.Unmarshal(meta, &m); err != nil {
			t.Fatal(err)
		}
		_, objErr := os.Stat(filepath.Join(vdir, "object"))
		if v.DeleteMarker {
			markers++
			if m["deleteMarker"] != true || objErr == nil {
				t.Errorf("delete marker %s exported as %v (object file: %v)", v.VersionID, m, objErr)
			}
			continue
		}
		obj, err := os.ReadFile(filepath.Join(vdir, "object")) //nolint:gosec // test export
		if err != nil {
			t.Fatal(err)
		}
		lock, _ := m["objectLock"].(map[string]any)
		if m["bucket"] != v.Bucket || m["key"] != v.Key || m["versionId"] != v.VersionID || m["sha256"] != sha(obj) ||
			lock["retainUntil"] != until.Format(time.RFC3339) || lock["mode"] != "COMPLIANCE" {
			t.Errorf("metadata %v", m)
		}
	}
	if markers != 1 {
		t.Errorf("%d delete markers", markers)
	}

	manifest, err := os.ReadFile(filepath.Join(root, "MANIFEST.sha256")) //nolint:gosec // test export
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(manifest))
	for sc.Scan() {
		sum, path, ok := strings.Cut(sc.Text(), "  ")
		if !ok {
			t.Fatalf("manifest line %q", sc.Text())
		}
		listed[path] = sum
	}
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		// export.json carries the manifest's own checksum, so the manifest
		// cannot list it (as in the export fixtures).
		if rel == "export.json" {
			return nil
		}
		if rel == "MANIFEST.sha256" {
			if _, ok := listed[rel]; ok {
				t.Error("the manifest lists itself")
			}
			return nil
		}
		data, _ := os.ReadFile(p) //nolint:gosec // test export
		if listed[rel] != sha(data) {
			t.Errorf("manifest %s: %q, file %s", rel, listed[rel], sha(data))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	var summary map[string]any
	data, err := os.ReadFile(filepath.Join(root, "export.json")) //nolint:gosec // test export
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &summary); err != nil {
		t.Fatal(err)
	}
	prefixes := map[string]float64{}
	for _, p := range summary["prefixes"].([]any) {
		pm := p.(map[string]any)
		prefixes[pm["prefix"].(string)] = pm["objectVersions"].(float64)
	}
	if prefixes["records/"] != 1 || prefixes["conformance/"] != 1 || prefixes["smoke/"] != 3 {
		t.Errorf("prefixes %v", prefixes)
	}
	if summary["kind"] != "EvidenceExport" || summary["labName"] != "lab1" || summary["exportRunId"] != exportRunID || len(summary["buckets"].([]any)) != 2 {
		t.Errorf("export.json %v", summary)
	}
}

// After the export, a fresh listing verifies it; the final destroy event is
// appended and listed in the manifest after the verification.
func TestVerifyAndAppendTheDestroyEvent(t *testing.T) {
	_, c, _ := labStore(t)
	dir := t.TempDir()
	e := exporter(c, evidence.DirTarget{Root: dir})
	ctx := context.Background()
	res, err := e.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v, err := e.Verify(ctx, res)
	if err != nil || !v.Complete() {
		t.Fatalf("verification %+v, err %v", v, err)
	}
	event := []byte(`{"action":"deployer.destroy","result":"success"}` + "\n")
	if err := e.AppendDestroyEvent(res, event); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, res.Root)
	got, err := os.ReadFile(filepath.Join(root, "audit", "deployer-destroy.ndjson")) //nolint:gosec // test export
	if err != nil || !bytes.Equal(got, event) {
		t.Fatalf("destroy event %q, err %v", got, err)
	}
	manifest, _ := os.ReadFile(filepath.Join(root, "MANIFEST.sha256")) //nolint:gosec // test export
	if !strings.Contains(string(manifest), sha(event)+"  audit/deployer-destroy.ndjson") {
		t.Error("the destroy event is not in the manifest")
	}
	var summary struct {
		ManifestSha256 string `json:"manifestSha256"`
		Verification   struct {
			VerifiedAt string   `json:"verifiedAt"`
			Missing    []string `json:"missing"`
		} `json:"verification"`
	}
	data, _ := os.ReadFile(filepath.Join(root, "export.json")) //nolint:gosec // test export
	if err := json.Unmarshal(data, &summary); err != nil {
		t.Fatal(err)
	}
	if summary.ManifestSha256 != sha(manifest) || summary.Verification.VerifiedAt == "" || summary.Verification.Missing == nil {
		t.Errorf("export.json %+v", summary)
	}
}

// A version added after the export is missing from it.
func TestVerifyFindsAVersionAddedLater(t *testing.T) {
	s, c, _ := labStore(t)
	e := exporter(c, evidence.DirTarget{Root: t.TempDir()})
	ctx := context.Background()
	res, err := e.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.Put(evidence.Bucket, "records/lab1/2026/11/01LATER.json", []byte("{}"))
	v, err := e.Verify(ctx, res)
	if err != nil {
		t.Fatal(err)
	}
	if v.Complete() || !slices.ContainsFunc(v.Missing, func(m string) bool { return strings.Contains(m, "01LATER") }) {
		t.Errorf("verification %+v", v)
	}
}

// An S3-compatible target keeps every object write-once until its original
// retention date.
func TestExportToAnS3Target(t *testing.T) {
	_, c, until := labStore(t)
	target := fakes3.New(t)
	target.CreateBucket("lab-archive")
	tc := &s3sts.Client{Endpoint: target.URL, Credentials: exportCreds{}}
	e := exporter(c, &evidence.S3Target{Client: tc, Bucket: "lab-archive", Prefix: "exports"})
	ctx := context.Background()
	res, err := e.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	key := "exports/" + res.Root + "/evidence/records/lab1/2026/10/01JBQ5X3Z9K8M2N4P6R7T0V1W2.json"
	var found *fakes3.Object
	for _, k := range target.Keys("lab-archive", key) {
		if strings.HasSuffix(k, "/object") {
			found = target.Latest("lab-archive", k)
		}
	}
	if found == nil {
		t.Fatalf("record not in the target: %v", target.Keys("lab-archive", "exports/"))
	}
	if found.LockMode != "COMPLIANCE" || !found.RetainUntil.Equal(until) {
		t.Errorf("target object lock %s until %s, want COMPLIANCE until %s", found.LockMode, found.RetainUntil, until)
	}
	if v, err := e.Verify(ctx, res); err != nil || !v.Complete() {
		t.Errorf("verification of the S3 export %+v, err %v", v, err)
	}
}
