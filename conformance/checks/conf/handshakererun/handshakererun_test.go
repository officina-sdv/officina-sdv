// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package handshakererun

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// fakeLab is idempotent unless a field breaks it.
type fakeLab struct {
	runs          map[string]int
	notIdempotent string // this job changes something on every run
	countGrows    bool
	storageRotate bool // the storage job renews aged keys
	keys          map[string]string
}

func newFake() *fakeLab {
	return &fakeLab{runs: map[string]int{}, keys: map[string]string{"officina-audit-collector": "AK1", "officina-rgw-admin": "AK2"}}
}

func (f *fakeLab) output(job string) string {
	f.runs[job]++
	n := 0
	if f.runs[job] == 1 || job == f.notIdempotent {
		n = 3
	}
	return fmt.Sprintf("%s: done\nchanges: %d\n", job, n)
}

func (f *fakeLab) RunJob(_ context.Context, job string) (string, error) {
	if job == "storage" && f.storageRotate && f.runs[job] >= 2 {
		f.keys["officina-audit-collector"] = "AK3"
		return "changes: 1\n", nil
	}
	return f.output(job), nil
}

func (f *fakeLab) RunRotation(context.Context, string) (string, error) {
	return f.output("rotate-secrets"), nil
}

func (f *fakeLab) Counts(context.Context) (Counts, error) {
	c := Counts{Clients: 6, Secrets: 12, Users: 2}
	if f.countGrows {
		c.Clients += f.runs["sso"]
	}
	return c, nil
}

func (f *fakeLab) AgeStorageKeys(context.Context) error { return nil }

func (f *fakeLab) StorageKeys(context.Context) (map[string]string, error) {
	out := map[string]string{}
	for k, v := range f.keys {
		out[k] = v
	}
	return out, nil
}

func evalFake(t *testing.T, src Source) checks.Report {
	t.Helper()
	r, err := Evaluate(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestHandshakeRerunPasses(t *testing.T) {
	if r := evalFake(t, newFake()); r.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", r.Verdict, r.Observations)
	}
}

func TestHandshakeRerunFailures(t *testing.T) {
	cases := map[string]struct {
		breakIt func(f *fakeLab)
		want    string
	}{
		"sso changes again":         {func(f *fakeLab) { f.notIdempotent = "sso" }, "second run of sso"},
		"rotation changes again":    {func(f *fakeLab) { f.notIdempotent = "rotate-secrets" }, "second run of rotate-secrets"},
		"clients grow":              {func(f *fakeLab) { f.countGrows = true }, "counts changed"},
		"storage renews an old key": {func(f *fakeLab) { f.storageRotate = true }, "replaced S3 store keys"},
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

func TestLabSourceReportsWhatItNeeds(t *testing.T) {
	r := evalFake(t, &LabSource{})
	if r.Verdict != checks.Fail || !strings.Contains(strings.Join(r.Observations, "\n"), "needs") {
		t.Errorf("verdict %s: %v", r.Verdict, r.Observations)
	}
	s := &LabSource{}
	ctx := context.Background()
	if _, err := s.RunRotation(ctx, RotationScope); err == nil {
		t.Error("rotation without the workflow accepted")
	}
	if _, err := s.Counts(ctx); err == nil {
		t.Error("counts without access accepted")
	}
	if err := s.AgeStorageKeys(ctx); err == nil {
		t.Error("ageing keys without access accepted")
	}
	if _, err := s.StorageKeys(ctx); err == nil {
		t.Error("keys without access accepted")
	}
}

func TestChanges(t *testing.T) {
	if n, err := Changes("a\nchanges: 2\nchanges: 4\n"); err != nil || n != 4 {
		t.Errorf("changes %d, err %v", n, err)
	}
	if _, err := Changes("nothing"); err == nil {
		t.Error("output without a changes line accepted")
	}
}
