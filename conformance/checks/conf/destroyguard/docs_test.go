// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package destroyguard

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// s3Mode gives the fake an S3-compatible export store.
var s3Mode bool

func (h harness) ExportS3() (S3Export, bool) {
	return S3Export{Bucket: "officina-exports", Prefix: "lab1", CredentialsFile: "export-store.yaml"}, s3Mode
}

func (h harness) FetchExport(context.Context) (string, error) {
	roots, _ := filepath.Glob(filepath.Join(h.host, "officina-export-lab1-*"))
	if len(roots) != 1 {
		return "", nil
	}
	return roots[0], nil
}

// RunDocumented runs the documented destroy like the fake's own, and the
// documented manifest check as sha256sum -c does.
func (h harness) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	if form == FormCheckExport {
		if _, bad, err := CheckManifest(in.Dir); err != nil || len(bad) > 0 {
			return labkit.DeployerResult{ExitCode: 1}, nil
		}
		return labkit.DeployerResult{}, nil
	}
	return h.Destroy(ctx, confkittest.DeployerArgs(form, in.Values)...)
}

// The valid destroy is a documented one, to a directory or to an
// S3-compatible store, and its export is checked with the documented
// sha256sum -c.
func TestDestroyRunsTheDocumentedCommands(t *testing.T) {
	r := evalFake(t, &fakeLab{})
	if r.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", r.Verdict, r.Observations)
	}
	confkittest.RequireForms(t, r, []string{FormDestroyDir, FormCheckExport})

	s3Mode = true
	defer func() { s3Mode = false }()
	r = evalFake(t, &fakeLab{})
	if r.Verdict != checks.Pass {
		t.Fatalf("S3 export: verdict %s: %v", r.Verdict, r.Observations)
	}
	confkittest.RequireForms(t, r, []string{FormDestroyS3, FormCheckExport})

	s3Mode = false
	r = evalFake(t, &fakeLab{badManifest: true})
	for _, f := range confkittest.ReportedForms(r) {
		if f == FormCheckExport {
			t.Error("a manifest that does not check was reported as checked")
		}
	}
}
