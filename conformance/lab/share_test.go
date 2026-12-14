// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// Every check of a run sees the same run share, and nothing put into it
// reaches the record.
func TestRunShare(t *testing.T) {
	h := newHarness(t)
	const secret = "share-secret-value-0123456789"
	h.app.registry.MustRegister(checks.Check{Name: "ci.aa-put", Suite: checks.SuiteOffline,
		Run: func(_ context.Context, env *checks.Env) (checks.Report, error) {
			env.Share.Put(checks.ShareArgoCDToken, []byte(secret))
			return checks.Report{Verdict: checks.Pass}, nil
		}})
	var got string
	h.app.registry.MustRegister(checks.Check{Name: "ci.zz-get", Suite: checks.SuiteOffline,
		Run: func(_ context.Context, env *checks.Env) (checks.Report, error) {
			v, _ := env.Share.Get(checks.ShareArgoCDToken)
			got = string(v)
			return checks.Report{Verdict: checks.Pass}, nil
		}})
	if code := h.run("run", "--local", "ci.aa-put", "ci.zz-get", "--state", h.state); code != exitPass {
		t.Fatalf("exit %d\n%s%s", code, h.out.String(), h.err.String())
	}
	if got != secret {
		t.Errorf("the later check read %q", got)
	}
	err := filepath.WalkDir(h.state, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err == nil && strings.Contains(string(data), secret) {
			t.Errorf("%s holds the shared value", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
