// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package argoserversso

import (
	"context"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

type fakeInstall Install

func (f fakeInstall) FreshInstall(context.Context) (Install, error) { return Install(f), nil }

func TestInstalls(t *testing.T) {
	for name, c := range map[string]struct {
		in   Install
		pass bool
		want string
	}{
		"server without the secret in wave 4": {Install{ServerNeedsSecret: false, ServerWave: 4, RootHealthy: true}, true, ""},
		"server in wave 5 with the hook":      {Install{ServerNeedsSecret: true, ServerWave: 5, SSOJobPreSync: true, RootHealthy: true}, true, ""},
		"server needs the secret in wave 4":   {Install{ServerNeedsSecret: true, ServerWave: 4, SSOJobPreSync: true, RootHealthy: true}, false, "runs in wave 4"},
		"no PreSync hook":                     {Install{ServerNeedsSecret: true, ServerWave: 5, RootHealthy: true}, false, "PreSync hook false"},
		"stalled wave":                        {Install{ServerWave: 4, Stalled: []string{"argo-workflows"}, RootHealthy: true}, false, "argo-workflows stalled"},
		"root not healthy":                    {Install{ServerWave: 4}, false, "did not reach Healthy"},
	} {
		rep, err := Evaluate(context.Background(), fakeInstall(c.in))
		if err != nil {
			t.Fatal(err)
		}
		if c.pass != (rep.Verdict == checks.Pass) {
			t.Errorf("%s: verdict %s, %v", name, rep.Verdict, rep.Observations)
		}
		if !c.pass && !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
			t.Errorf("%s: observations %v, want %q", name, rep.Observations, c.want)
		}
	}
}

func TestLabWithoutWave5Fails(t *testing.T) {
	rep, err := Evaluate(context.Background(), &LabSource{})
	if err != nil || rep.Verdict != checks.Fail {
		t.Errorf("verdict %s, %v", rep.Verdict, err)
	}
}
