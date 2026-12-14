// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ManifestSha256 returns the SHA-256 of the manifest of the export below
// root.
func ManifestSha256(ctx context.Context, t ExportTarget, root string) (string, error) {
	data, err := t.Read(ctx, root+"/"+manifestFile)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", manifestFile, err)
	}
	return hexSum(data), nil
}

// CheckExport checks offline that the export below root, written and
// completed by an earlier destroy, still verifies: every file the manifest
// lists exists with its SHA-256, the manifest's SHA-256 equals both the
// summary's manifestSha256 and the recorded value, the summary's
// verification is complete, and the destroy event is listed. The object
// store is not read.
func CheckExport(ctx context.Context, t ExportTarget, root, recordedManifest string) error {
	data, err := t.Read(ctx, root+"/"+manifestFile)
	if err != nil {
		return fmt.Errorf("%s cannot be read: %w", manifestFile, err)
	}
	var problems []string
	sum := hexSum(data)
	if sum != recordedManifest {
		problems = append(problems, manifestFile+" differs from the recorded checksum")
	}
	manifest := readManifest(data)
	if len(manifest) == 0 {
		problems = append(problems, manifestFile+" lists no file")
	}
	var bad []string
	for rel, want := range manifest {
		b, err := t.Read(ctx, root+"/"+rel)
		if err != nil || hexSum(b) != want {
			bad = append(bad, rel)
		}
	}
	sort.Strings(bad)
	for _, rel := range bad {
		problems = append(problems, rel+" does not match "+manifestFile)
	}
	if _, ok := manifest[DestroyEventFile]; !ok {
		problems = append(problems, DestroyEventFile+" is not listed in "+manifestFile)
	}
	problems = append(problems, checkSummary(ctx, t, root, sum)...)
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// checkSummary checks export.json against the manifest's SHA-256 and its
// own verification.
func checkSummary(ctx context.Context, t ExportTarget, root, manifestSum string) []string {
	data, err := t.Read(ctx, root+"/"+summaryFile)
	if err != nil {
		return []string{summaryFile + " cannot be read"}
	}
	var s exportSummary
	if err := json.Unmarshal(data, &s); err != nil {
		return []string{summaryFile + " is not valid JSON"}
	}
	var out []string
	if s.ManifestSha256 != manifestSum {
		out = append(out, summaryFile+" names another "+manifestFile)
	}
	if s.Verification.VerifiedAt == "" || len(s.Verification.Missing) > 0 || len(s.Verification.Mismatched) > 0 {
		out = append(out, summaryFile+" has no complete verification")
	}
	return out
}
