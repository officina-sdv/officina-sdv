// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package operatorauth

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit/confkittest"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

func tmpdir(env []string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "TMPDIR="); ok {
			return v
		}
	}
	return ""
}

// RunDocumented answers documented commands as the command-line contract
// says, signed in as the input's user; the token print goes to the file the
// form redirects it to, and the AWS CLI reads it from there.
func (l *contractLab) RunDocumented(_ context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	token := filepath.Join(tmpdir(in.Env), "officina-token")
	if strings.HasPrefix(form, "aws sts assume-role-with-web-identity") {
		if b, err := os.ReadFile(token); err != nil || len(b) == 0 || tmpdir(in.Env) == "" {
			return labkit.DeployerResult{ExitCode: 255, Stderr: []byte("no web identity token")}, nil
		}
		return labkit.DeployerResult{Stdout: []byte(`{"Credentials":{"AccessKeyId":"AK","Expiration":"2026-11-02T13:00:00Z"}}`)}, nil
	}
	o := l.answer(in.User, confkittest.DeployerArgs(form, in.Values))
	if l.breakIt != nil {
		l.breakIt(in.User, confkittest.DeployerArgs(form, in.Values), &o)
	}
	stdout := o.Stdout
	if strings.Contains(form, `> "$TMPDIR/officina-token"`) {
		if err := os.WriteFile(token, []byte(o.Stdout), 0o600); err != nil {
			return labkit.DeployerResult{ExitCode: 1}, nil
		}
		stdout = ""
	}
	return labkit.DeployerResult{ExitCode: o.ExitCode, Stdout: []byte(stdout), Stderr: []byte(o.Stderr)}, nil
}

// The scenario runs every documented command of the operator pages that it
// confirms: sign-in, alerts, versions, the auditor's token and its S3
// credentials, and the acknowledgement of an unverified-identity alert.
func TestOperatorAuthRunsTheDocumentedCommands(t *testing.T) {
	l := newLab()
	rep, err := Evaluate(context.Background(), l)
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	confkittest.RequireForms(t, rep, DocsCommands)

	broken := newLab()
	broken.breakIt = func(user string, args []string, o *Outcome) {
		if user == Auditor && len(args) > 1 && args[1] == "--print-token" {
			o.Stdout = ""
		}
	}
	rep, _ = Evaluate(context.Background(), broken)
	for _, f := range confkittest.ReportedForms(rep) {
		if strings.HasPrefix(f, "aws sts") || strings.Contains(f, "--print-token") {
			t.Errorf("reported %q although no token was printed", f)
		}
	}
}
