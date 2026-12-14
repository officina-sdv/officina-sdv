// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package idempotent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// fakeLab behaves like an idempotent lab unless a field breaks it.
type fakeLab struct {
	email        string
	applied      int
	extraChange  bool     // apply also changes an object outside the plan
	extraPlanned []Change // further changes the e-mail plan lists
	newAdminID   bool     // apply replaces the first administrator
	caChanges    bool     // apply with another CA changes the lab CA
	caNotBlocked bool     // plan with another CA does not refuse
	unavailable  bool     // the first administrator cannot be read
	ca           string
}

func newFake() *fakeLab {
	return &fakeLab{email: "admin@example.org", ca: "ca-1"}
}

func doc(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func emailChange() Change {
	return Change{Application: RootApplication, Resource: EmailResource, Action: "update", Reason: EmailReason}
}

func (f *fakeLab) pending(v Variant) []Change {
	if v == NewEmail && f.email != f.NewEmail() || v == Original && f.email != "admin@example.org" {
		return append([]Change{emailChange()}, f.extraPlanned...)
	}
	return nil
}

func (f *fakeLab) document(v Variant, applied bool) map[string]any {
	gitops := f.pending(v)
	m := map[string]any{
		"changeCount":    len(gitops),
		"infrastructure": map[string]any{"changes": []Change{}},
		"gitops":         map[string]any{"changes": gitops},
		"applyBlockers":  []confkit.Named{},
	}
	if v == OtherCA && !f.caNotBlocked {
		m["applyBlockers"] = []confkit.Named{{Name: CABlocker, Reason: "certificateAuthority: changing the certificate authority of an installed lab is not supported"}}
	}
	if applied {
		m["applied"] = map[string]any{"infrastructure": []Change{}, "gitops": gitops}
	}
	return m
}

func (f *fakeLab) Plan(_ context.Context, v Variant) (labkit.DeployerResult, error) {
	code := 0
	if v == OtherCA && !f.caNotBlocked {
		code = 3
	}
	b, _ := json.Marshal(f.document(v, false))
	return labkit.DeployerResult{ExitCode: code, Stdout: b}, nil
}

func (f *fakeLab) Apply(_ context.Context, v Variant) (labkit.DeployerResult, error) {
	if v == OtherCA {
		if f.caChanges {
			f.ca = "ca-2"
		}
		return labkit.DeployerResult{ExitCode: 3, Stdout: []byte(`{}`)}, nil
	}
	b, _ := json.Marshal(f.document(v, true))
	f.applied++
	switch v {
	case NewEmail:
		f.email = f.NewEmail()
	case Original:
		f.email = "admin@example.org"
	}
	return labkit.DeployerResult{Stdout: b}, nil
}

func (f *fakeLab) NewEmail() string { return "officina-conformance-idempotent@example.org" }

func (f *fakeLab) Snapshot(context.Context) (confkit.ClusterSnapshot, error) {
	s := confkit.ClusterSnapshot{
		{Resource: "applications.argoproj.io", Namespace: "argocd", Name: "handshake"}: "app-" + f.email,
		{Resource: "configmaps", Namespace: "kube-system", Name: "other"}:              "same",
	}
	if f.extraChange && f.applied > 0 {
		s[confkit.Object{Resource: "configmaps", Namespace: "kube-system", Name: "other"}] = "changed"
	}
	return s, nil
}

func (f *fakeLab) Allowed(o confkit.Object, _ string) bool {
	return o.Resource == "applications.argoproj.io" && o.Name == "handshake"
}

func (f *fakeLab) FirstAdmin(context.Context) (AdminUser, error) {
	if f.unavailable {
		return AdminUser{}, needs("read access to the first administrator")
	}
	id := "user-1"
	if f.newAdminID && f.applied > 0 {
		id = "user-2"
	}
	return AdminUser{ID: id, Email: f.email}, nil
}

func (f *fakeLab) HandoverFiles() ([]string, error) { return nil, nil }
func (f *fakeLab) CAState(context.Context) (string, error) {
	return f.ca, nil
}
func (f *fakeLab) Close() {}

func evalFake(t *testing.T, f *fakeLab) checks.Report {
	t.Helper()
	r, err := Evaluate(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestIdempotentLabPasses(t *testing.T) {
	r := evalFake(t, newFake())
	if r.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", r.Verdict, r.Observations)
	}
}

func TestIdempotentFailures(t *testing.T) {
	cases := map[string]struct {
		breakIt func(f *fakeLab)
		want    string
	}{
		"apply changes an unplanned object": {func(f *fakeLab) { f.extraChange = true }, "outside the planned change"},
		"the e-mail plans more": {func(f *fakeLab) {
			f.extraPlanned = []Change{{Application: RootApplication, Resource: StorageResource, Action: "update", Reason: EmailReason}}
		}, StorageResource},
		"the first administrator replaced": {func(f *fakeLab) { f.newAdminID = true }, "user ID changed"},
		"a CA change reaches the lab":      {func(f *fakeLab) { f.caChanges = true }, "certificate authority in the lab changed"},
		"a CA change not refused":          {func(f *fakeLab) { f.caNotBlocked = true }, CABlocker},
		"no administrator access":          {func(f *fakeLab) { f.unavailable = true }, "needs read access"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFake()
			tc.breakIt(f)
			r := evalFake(t, f)
			if r.Verdict != checks.Fail {
				t.Fatalf("verdict %s, want fail", r.Verdict)
			}
			if !strings.Contains(strings.Join(r.Observations, "\n"), tc.want) {
				t.Errorf("problems %v lack %q", r.Observations, tc.want)
			}
		})
	}
}

func makeDirs(dir string) error { return os.MkdirAll(filepath.Join(dir, "secrets"), 0o700) }

func TestParse(t *testing.T) {
	if _, err := Parse([]byte("not json")); err == nil {
		t.Error("invalid output accepted")
	}
	d, err := Parse(doc(t, map[string]any{"changeCount": 1, "gitops": map[string]any{"changes": []Change{emailChange()}}}))
	if err != nil || len(d.changes()) != 1 || d.changes()[0].String() != "update officina-sdv Application/handshake (config: administrator.email)" {
		t.Errorf("parsed %+v, err %v", d, err)
	}
}

func TestVariantNames(t *testing.T) {
	for _, v := range []Variant{Original, NewEmail, OtherCA} {
		if v.String() == "" {
			t.Errorf("variant %d has no name", v)
		}
	}
}

func TestReplaceCAWritesAnotherCA(t *testing.T) {
	dir := t.TempDir()
	cfg := map[string]any{"certificateAuthority": map[string]any{
		"certificate": "/etc/officina/ca.crt", "privateKey": map[string]any{"path": "/run/secrets/officina/ca.key"},
	}}
	if err := makeDirs(dir); err != nil {
		t.Fatal(err)
	}
	if err := replaceCA(cfg, dir); err != nil {
		t.Fatal(err)
	}
	if err := replaceCA(map[string]any{"certificateAuthority": map[string]any{"certificate": "/elsewhere/ca.crt"}}, dir); err == nil {
		t.Error("a CA outside the configuration directory accepted")
	}
	if err := replaceCA(map[string]any{}, dir); err == nil {
		t.Error("a configuration without a CA accepted")
	}
}
