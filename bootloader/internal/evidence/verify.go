// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ListedVersion is one entry of a fresh listing of the store, with the
// SHA-256 of the object as the store serves it now.
type ListedVersion struct {
	Bucket       string `json:"bucket"`
	Key          string `json:"key"`
	VersionID    string `json:"versionId"`
	SHA256       string `json:"sha256,omitempty"`
	DeleteMarker bool   `json:"deleteMarker,omitempty"`
}

func (v ListedVersion) String() string { return v.Bucket + "/" + v.Key + "@" + v.VersionID }

// Verification is the result of comparing an export with the store.
type Verification struct {
	VerifiedAt string   `json:"verifiedAt"`
	Missing    []string `json:"missing"`
	Mismatched []string `json:"mismatched"`
}

// Complete reports an export that holds every version, each matching.
func (v Verification) Complete() bool { return len(v.Missing) == 0 && len(v.Mismatched) == 0 }

func readManifest(data []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if sum, rel, ok := strings.Cut(sc.Text(), "  "); ok {
			out[rel] = sum
		}
	}
	return out
}

// VerifyExport compares the export below root with a fresh listing: the set
// of (bucket, key, version) must be the same, and every file's SHA-256 must
// equal the manifest and, for objects, the store.
func VerifyExport(t ExportTarget, root string, listing []ListedVersion, now time.Time) (Verification, error) {
	ctx := context.Background()
	v := Verification{VerifiedAt: now.UTC().Format(time.RFC3339), Missing: []string{}, Mismatched: []string{}}
	data, err := t.Read(ctx, root+"/"+manifestFile)
	if err != nil {
		return v, fmt.Errorf("read the manifest: %w", err)
	}
	manifest := readManifest(data)
	for rel, sum := range manifest {
		b, err := t.Read(ctx, root+"/"+rel)
		if err != nil || hexSum(b) != sum {
			v.Mismatched = append(v.Mismatched, rel)
		}
	}
	listed := map[string]bool{}
	for _, l := range listing {
		dir := versionDir(ObjectVersion{Bucket: l.Bucket, Key: l.Key, VersionID: l.VersionID})
		listed[dir] = true
		if l.DeleteMarker {
			meta, ok := manifest[dir+"/metadata.json"]
			if !ok {
				v.Missing = append(v.Missing, l.String())
				continue
			}
			b, err := t.Read(ctx, root+"/"+dir+"/metadata.json")
			var m struct {
				DeleteMarker bool `json:"deleteMarker"`
			}
			if err != nil || hexSum(b) != meta || json.Unmarshal(b, &m) != nil || !m.DeleteMarker {
				v.Mismatched = append(v.Mismatched, l.String())
			}
			continue
		}
		sum, ok := manifest[dir+"/object"]
		if !ok {
			v.Missing = append(v.Missing, l.String())
			continue
		}
		if sum != l.SHA256 {
			v.Mismatched = append(v.Mismatched, l.String())
		}
	}
	// A version in the export that the store does not list is a mismatch.
	for rel := range manifest {
		dir, ok := strings.CutSuffix(rel, "/metadata.json")
		if ok && !listed[dir] {
			v.Mismatched = append(v.Mismatched, rel)
		}
	}
	sort.Strings(v.Missing)
	sort.Strings(v.Mismatched)
	return v, nil
}

// Verify lists both buckets again, reads every object version, and
// compares the export with them.
func (e *Exporter) Verify(ctx context.Context, res ExportResult) (Verification, error) {
	versions, err := e.Source.ListVersions(ctx)
	if err != nil {
		return Verification{}, err
	}
	listing := make([]ListedVersion, 0, len(versions))
	for _, ov := range versions {
		l := ListedVersion{Bucket: ov.Bucket, Key: ov.Key, VersionID: ov.VersionID, DeleteMarker: ov.DeleteMarker}
		if !ov.DeleteMarker {
			c, err := e.Source.Get(ctx, ov)
			if err != nil {
				return Verification{}, err
			}
			l.SHA256 = hexSum(c.Body)
		}
		listing = append(listing, l)
	}
	v, err := VerifyExport(e.Target, res.Root, listing, e.now())
	if err == nil {
		e.verified = &v
	}
	return v, err
}
