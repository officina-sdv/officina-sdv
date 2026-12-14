// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/s3sts"
)

// The buckets an export holds, with their directories in the export.
const (
	AuditBucket = "officina-audit"
	// ReaderRole is the object store role that reads every version of both
	// buckets for the export.
	ReaderRole = "export-reader"
	// DestroyEventFile receives the final destroy audit event in the export.
	DestroyEventFile = "audit/deployer-destroy.ndjson"
	manifestFile     = "MANIFEST.sha256"
	summaryFile      = "export.json"
)

var exportDirs = map[string]string{Bucket: "evidence", AuditBucket: "audit"}

// exportPrefixes are counted in the summary.
var exportPrefixes = []string{"records/", "conformance/", "smoke/"}

// ObjectVersion is one version or delete marker of a bucket.
type ObjectVersion struct {
	Bucket, Key, VersionID string
	DeleteMarker           bool
	LastModified           string
	Size                   int64
	ETag                   string
}

// VersionContent is the content of an object version and what the store
// says about it.
type VersionContent struct {
	Body        []byte
	Checksum    string // base64 SHA-256 from the store, if any
	LockMode    string
	RetainUntil time.Time
	LegalHold   string
}

// ExportSource reads every version of the two buckets.
type ExportSource interface {
	ListVersions(ctx context.Context) ([]ObjectVersion, error)
	Get(ctx context.Context, v ObjectVersion) (VersionContent, error)
}

// StoreSource reads the lab's object store with the export-reader role.
type StoreSource struct {
	Client *s3sts.Client
}

type listVersionsResult struct {
	IsTruncated         bool   `xml:"IsTruncated"`
	NextKeyMarker       string `xml:"NextKeyMarker"`
	NextVersionIDMarker string `xml:"NextVersionIdMarker"`
	Versions            []struct {
		Key          string `xml:"Key"`
		VersionID    string `xml:"VersionId"`
		LastModified string `xml:"LastModified"`
		Size         int64  `xml:"Size"`
		ETag         string `xml:"ETag"`
	} `xml:"Version"`
	DeleteMarkers []struct {
		Key          string `xml:"Key"`
		VersionID    string `xml:"VersionId"`
		LastModified string `xml:"LastModified"`
	} `xml:"DeleteMarker"`
}

// ListVersions implements ExportSource: ListObjectVersions of both buckets,
// all pages.
func (s *StoreSource) ListVersions(ctx context.Context) ([]ObjectVersion, error) {
	var out []ObjectVersion
	for _, b := range []string{Bucket, AuditBucket} {
		keyMarker, versionMarker := "", ""
		for {
			q := url.Values{"versions": {""}}
			if keyMarker != "" {
				q.Set("key-marker", keyMarker)
				q.Set("version-id-marker", versionMarker)
			}
			r, err := s.Client.Do(ctx, http.MethodGet, b, "", q, nil, nil)
			if err != nil {
				return nil, fmt.Errorf("list the versions of %s: %w", b, err)
			}
			var res listVersionsResult
			if err := xml.Unmarshal(r.Body, &res); err != nil {
				return nil, fmt.Errorf("list the versions of %s: %w", b, err)
			}
			for _, v := range res.Versions {
				out = append(out, ObjectVersion{Bucket: b, Key: v.Key, VersionID: v.VersionID, LastModified: v.LastModified, Size: v.Size, ETag: v.ETag})
			}
			for _, d := range res.DeleteMarkers {
				out = append(out, ObjectVersion{Bucket: b, Key: d.Key, VersionID: d.VersionID, LastModified: d.LastModified, DeleteMarker: true})
			}
			if !res.IsTruncated || res.NextKeyMarker == "" {
				break
			}
			keyMarker, versionMarker = res.NextKeyMarker, res.NextVersionIDMarker
		}
	}
	sortVersions(out)
	return out, nil
}

func sortVersions(vs []ObjectVersion) {
	sort.Slice(vs, func(i, j int) bool {
		a, b := vs[i], vs[j]
		if a.Bucket != b.Bucket {
			return a.Bucket < b.Bucket
		}
		if a.Key != b.Key {
			return a.Key < b.Key
		}
		return a.VersionID < b.VersionID
	})
}

// Get implements ExportSource.
func (s *StoreSource) Get(ctx context.Context, v ObjectVersion) (VersionContent, error) {
	h := http.Header{}
	h.Set("x-amz-checksum-mode", "ENABLED")
	r, err := s.Client.Do(ctx, http.MethodGet, v.Bucket, v.Key, url.Values{"versionId": {v.VersionID}}, h, nil)
	if err != nil {
		return VersionContent{}, fmt.Errorf("read %s/%s@%s: %w", v.Bucket, v.Key, v.VersionID, err)
	}
	c := VersionContent{Body: r.Body, Checksum: r.Header.Get("X-Amz-Checksum-Sha256"), LockMode: r.Header.Get("X-Amz-Object-Lock-Mode"),
		LegalHold: r.Header.Get("X-Amz-Object-Lock-Legal-Hold")}
	if u := r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date"); u != "" {
		if c.RetainUntil, err = time.Parse(time.RFC3339, u); err != nil {
			return VersionContent{}, fmt.Errorf("%s/%s@%s: retain-until %q: %w", v.Bucket, v.Key, v.VersionID, u, err)
		}
	}
	return c, nil
}

// ExportTarget receives the export files, by path relative to the target.
type ExportTarget interface {
	// Write stores a file; retainUntil, when set, keeps it write-once.
	Write(ctx context.Context, rel string, data []byte, retainUntil time.Time) error
	Read(ctx context.Context, rel string) ([]byte, error)
	// List returns the files below a directory, relative to the target.
	List(ctx context.Context, dir string) ([]string, error)
}

// DirTarget is a directory on a volume mounted into the deployer container.
type DirTarget struct{ Root string }

func (d DirTarget) path(rel string) string { return filepath.Join(d.Root, filepath.FromSlash(rel)) }

// Write implements ExportTarget.
func (d DirTarget) Write(_ context.Context, rel string, data []byte, _ time.Time) error {
	p := d.path(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o600)
}

// Read implements ExportTarget.
func (d DirTarget) Read(_ context.Context, rel string) ([]byte, error) {
	return os.ReadFile(d.path(rel)) //nolint:gosec // inside the export target
}

// List implements ExportTarget.
func (d DirTarget) List(_ context.Context, dir string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(d.path(dir), func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		rel, err := filepath.Rel(d.Root, p)
		out = append(out, filepath.ToSlash(rel))
		return err
	})
	sort.Strings(out)
	return out, err
}

// S3Target is a bucket of another S3-compatible store; objects with a
// retention date are written with COMPLIANCE retention until that date.
type S3Target struct {
	Client *s3sts.Client
	Bucket string
	Prefix string
}

func (t *S3Target) key(rel string) string { return path.Join(t.Prefix, rel) }

// Write implements ExportTarget.
func (t *S3Target) Write(ctx context.Context, rel string, data []byte, retainUntil time.Time) error {
	h := http.Header{}
	if !retainUntil.IsZero() {
		h = s3sts.LockHeaders(retainUntil)
	}
	_, err := t.Client.PutObject(ctx, t.Bucket, t.key(rel), data, h)
	return err
}

// Read implements ExportTarget.
func (t *S3Target) Read(ctx context.Context, rel string) ([]byte, error) {
	return t.Client.GetObject(ctx, t.Bucket, t.key(rel))
}

// List implements ExportTarget.
func (t *S3Target) List(ctx context.Context, dir string) ([]string, error) {
	keys, err := t.Client.List(ctx, t.Bucket, t.key(dir)+"/")
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, strings.TrimPrefix(strings.TrimPrefix(k, t.Prefix), "/"))
	}
	return out, nil
}

// Exporter writes the export of a lab.
type Exporter struct {
	Source           ExportSource
	Target           ExportTarget
	Lab, RunID       string
	Operator         string
	SigningPublicKey string
	Now              func() time.Time

	verified *Verification
}

// ExportResult is a written export.
type ExportResult struct {
	// Root is the export directory, relative to the target.
	Root     string
	Versions []ObjectVersion
	// files maps each file below Root to its SHA-256.
	files   map[string]string
	summary exportSummary
}

type bucketCount struct {
	Name           string `json:"name"`
	ObjectVersions int    `json:"objectVersions"`
	Bytes          int64  `json:"bytes"`
}

type prefixCount struct {
	Bucket         string `json:"bucket"`
	Prefix         string `json:"prefix"`
	ObjectVersions int    `json:"objectVersions"`
}

type exportSummary struct {
	APIVersion       string        `json:"apiVersion"`
	Kind             string        `json:"kind"`
	LabName          string        `json:"labName"`
	ExportRunID      string        `json:"exportRunId"`
	ExportedAt       string        `json:"exportedAt"`
	Operator         string        `json:"operator"`
	Buckets          []bucketCount `json:"buckets"`
	Prefixes         []prefixCount `json:"prefixes"`
	SigningPublicKey string        `json:"signingPublicKey"`
	ManifestSha256   string        `json:"manifestSha256"`
	Verification     Verification  `json:"verification"`
}

func (e *Exporter) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// versionDir is the directory of an object version below the export root.
func versionDir(v ObjectVersion) string {
	return exportDirs[v.Bucket] + "/" + v.Key + "/" + v.VersionID
}

func (e *Exporter) write(ctx context.Context, res *ExportResult, rel string, data []byte, until time.Time) error {
	if err := e.Target.Write(ctx, res.Root+"/"+rel, data, until); err != nil {
		return fmt.Errorf("export %s: %w", rel, err)
	}
	res.files[rel] = hexSum(data)
	return nil
}

// Export writes every object version and delete marker of both buckets
// with its metadata, then the manifest and the summary.
func (e *Exporter) Export(ctx context.Context) (ExportResult, error) {
	if e.Source == nil || e.Target == nil || e.Lab == "" || e.RunID == "" {
		return ExportResult{}, errors.New("export: source, target, lab and run are required")
	}
	res := ExportResult{Root: "officina-export-" + e.Lab + "-" + e.RunID, files: map[string]string{}}
	versions, err := e.Source.ListVersions(ctx)
	if err != nil {
		return res, err
	}
	res.Versions = versions
	buckets := map[string]*bucketCount{Bucket: {Name: Bucket}, AuditBucket: {Name: AuditBucket}}
	prefixes := map[string]int{}
	for _, v := range versions {
		meta := map[string]any{"bucket": v.Bucket, "key": v.Key, "versionId": v.VersionID, "lastModified": v.LastModified}
		var until time.Time
		if v.DeleteMarker {
			meta["deleteMarker"] = true
		} else {
			c, err := e.Source.Get(ctx, v)
			if err != nil {
				return res, err
			}
			until = c.RetainUntil
			meta["size"], meta["etag"], meta["sha256"] = len(c.Body), v.ETag, hexSum(c.Body)
			if c.Checksum != "" {
				meta["checksumFromStore"] = map[string]string{"algorithm": "SHA256", "value": c.Checksum}
			}
			if c.LockMode != "" {
				hold := c.LegalHold
				if hold == "" {
					hold = "OFF"
				}
				meta["objectLock"] = map[string]string{"mode": c.LockMode, "retainUntil": c.RetainUntil.UTC().Format(time.RFC3339), "legalHold": hold}
			}
			if err := e.write(ctx, &res, versionDir(v)+"/object", c.Body, until); err != nil {
				return res, err
			}
			buckets[v.Bucket].Bytes += int64(len(c.Body))
		}
		buckets[v.Bucket].ObjectVersions++
		for _, p := range exportPrefixes {
			if v.Bucket == Bucket && strings.HasPrefix(v.Key, p) {
				prefixes[p]++
			}
		}
		data, err := json.MarshalIndent(meta, "", "  ")
		if err != nil {
			return res, err
		}
		if err := e.write(ctx, &res, versionDir(v)+"/metadata.json", data, until); err != nil {
			return res, err
		}
	}
	res.summary = exportSummary{APIVersion: "evidence.officina-sdv.github.io/v1alpha1", Kind: "EvidenceExport", LabName: e.Lab,
		ExportRunID: e.RunID, ExportedAt: e.now().UTC().Format(time.RFC3339), Operator: e.Operator,
		Buckets: []bucketCount{*buckets[Bucket], *buckets[AuditBucket]}, SigningPublicKey: e.SigningPublicKey,
		Verification: Verification{Missing: []string{}, Mismatched: []string{}}}
	for _, p := range exportPrefixes {
		res.summary.Prefixes = append(res.summary.Prefixes, prefixCount{Bucket: Bucket, Prefix: p, ObjectVersions: prefixes[p]})
	}
	return res, e.finish(ctx, &res)
}

// finish writes the manifest and the summary.
func (e *Exporter) finish(ctx context.Context, res *ExportResult) error {
	rels := make([]string, 0, len(res.files))
	for rel := range res.files {
		if rel != summaryFile {
			rels = append(rels, rel)
		}
	}
	sort.Strings(rels)
	var b strings.Builder
	for _, rel := range rels {
		b.WriteString(res.files[rel] + "  " + rel + "\n")
	}
	manifest := []byte(b.String())
	if err := e.Target.Write(ctx, res.Root+"/"+manifestFile, manifest, time.Time{}); err != nil {
		return fmt.Errorf("export the manifest: %w", err)
	}
	res.summary.ManifestSha256 = hexSum(manifest)
	data, err := json.MarshalIndent(res.summary, "", "  ")
	if err != nil {
		return err
	}
	if err := e.Target.Write(ctx, res.Root+"/"+summaryFile, data, time.Time{}); err != nil {
		return fmt.Errorf("export the summary: %w", err)
	}
	return nil
}

// AppendDestroyEvent adds the final destroy audit event to the export,
// after the verification, and lists it in the manifest; the summary then
// carries the verification.
func (e *Exporter) AppendDestroyEvent(res ExportResult, event []byte) error {
	ctx := context.Background()
	files := make(map[string]string, len(res.files)+1)
	for k, v := range res.files {
		files[k] = v
	}
	res.files = files
	if e.verified != nil {
		res.summary.Verification = *e.verified
	}
	if err := e.write(ctx, &res, DestroyEventFile, event, time.Time{}); err != nil {
		return err
	}
	return e.finish(ctx, &res)
}
