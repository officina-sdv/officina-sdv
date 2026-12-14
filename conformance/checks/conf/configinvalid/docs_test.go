// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package configinvalid

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// noChmod makes the documented chmod a no-op.
var noChmod bool

// RunDocumented applies the documented chmod in the scenario's working
// directory.
func (f *fakeSource) RunDocumented(_ context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	if form != FormChmod {
		return labkit.DeployerResult{ExitCode: 1}, nil
	}
	if in.Dir == "" {
		return labkit.DeployerResult{ExitCode: 1, Stderr: []byte("no working directory")}, nil
	}
	if !noChmod {
		for _, w := range confkittest.Words(form, nil)[2:] {
			if err := os.Chmod(filepath.Join(in.Dir, w), 0o600); err != nil {
				return labkit.DeployerResult{ExitCode: 1, Stderr: []byte(err.Error())}, nil
			}
		}
	}
	return labkit.DeployerResult{}, nil
}

// The documented chmod leaves the CA key and the SSH key readable by their
// owner only.
func TestDocumentedChmod(t *testing.T) {
	rep, err := Evaluate(context.Background(), &fakeSource{cases: cases(), answer: correct})
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	confkittest.RequireForms(t, rep, DocsCommands)

	noChmod = true
	defer func() { noChmod = false }()
	rep, err = Evaluate(context.Background(), &fakeSource{cases: cases(), answer: correct})
	if err != nil || rep.Verdict != checks.Fail || len(confkittest.ReportedForms(rep)) != 0 {
		t.Errorf("a chmod that changed nothing: verdict %s, forms %v", rep.Verdict, confkittest.ReportedForms(rep))
	}
}
