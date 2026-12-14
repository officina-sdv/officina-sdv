// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package checks_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/schemas"
	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

func validateResult(t *testing.T, r checks.Result) {
	t.Helper()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.ValidateDefJSON("evidence-record", "checkResult", data); err != nil {
		t.Fatalf("check result does not match the schema: %v\n%s", err, data)
	}
}

func TestResultMatchesSchema(t *testing.T) {
	for _, v := range []checks.Verdict{checks.Pass, checks.Fail, checks.Error} {
		c := checks.Check{
			Name:  "smoke.example-check",
			Suite: checks.SuiteSmoke,
			Run: func(context.Context, *checks.Env) (checks.Report, error) {
				if v == checks.Error {
					return checks.Report{}, errors.New("boom")
				}
				return checks.Report{Verdict: v, Details: map[string]any{"n": 1}, Observations: []string{"seen"}}, nil
			},
		}
		r := checks.Execute(context.Background(), c, &checks.Env{RunID: "01JBQ5X0000000000000000000"})
		if r.Verdict != v {
			t.Errorf("verdict: got %s, want %s", r.Verdict, v)
		}
		if r.Name != c.Name || r.Suite != c.Suite {
			t.Errorf("name/suite: got %s/%s", r.Name, r.Suite)
		}
		if r.EndedAt.Before(r.StartedAt) {
			t.Errorf("endedAt before startedAt")
		}
		validateResult(t, r)
	}
}

func TestSchemaRefusesBadResults(t *testing.T) {
	cases := map[string]string{
		"bad name":    `{"name":"smoke.Bad_Name","suite":"smoke","verdict":"pass","startedAt":"2026-10-30T10:00:00Z","endedAt":"2026-10-30T10:00:00Z"}`,
		"bad suite":   `{"name":"smoke.x","suite":"lab","verdict":"pass","startedAt":"2026-10-30T10:00:00Z","endedAt":"2026-10-30T10:00:00Z"}`,
		"bad verdict": `{"name":"smoke.x","suite":"smoke","verdict":"skipped","startedAt":"2026-10-30T10:00:00Z","endedAt":"2026-10-30T10:00:00Z"}`,
		"extra field": `{"name":"smoke.x","suite":"smoke","verdict":"pass","startedAt":"2026-10-30T10:00:00Z","endedAt":"2026-10-30T10:00:00Z","evidenceId":"x"}`,
	}
	for name, doc := range cases {
		if err := schemas.ValidateDefJSON("evidence-record", "checkResult", []byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRegistrationHasNoOtherIdentifier(t *testing.T) {
	typ := reflect.TypeFor[checks.Check]()
	var fields []string
	for f := range typ.Fields() {
		fields = append(fields, f.Name)
	}
	sort.Strings(fields)
	// NeedsServers is a declaration (whether the check needs the lab's
	// servers), not an identifier.
	want := []string{"Name", "NeedsServers", "Run", "Suite"}
	if !reflect.DeepEqual(fields, want) {
		t.Fatalf("Check fields: got %v, want exactly %v", fields, want)
	}
	if f, _ := typ.FieldByName("NeedsServers"); f.Type.Kind() != reflect.Bool {
		t.Errorf("NeedsServers is %s, want a boolean declaration", f.Type)
	}
	rtyp := reflect.TypeFor[checks.Result]()
	var rfields []string
	for f := range rtyp.Fields() {
		rfields = append(rfields, f.Tag.Get("json"))
	}
	sort.Strings(rfields)
	wantJSON := []string{"details,omitempty", "endedAt", "name", "observations,omitempty", "startedAt", "suite", "verdict"}
	if !reflect.DeepEqual(rfields, wantJSON) {
		t.Fatalf("Result fields: got %v, want %v", rfields, wantJSON)
	}
}

func TestRegistry(t *testing.T) {
	reg := checks.NewRegistry()
	run := func(context.Context, *checks.Env) (checks.Report, error) {
		return checks.Report{Verdict: checks.Pass}, nil
	}
	if err := reg.Register(checks.Check{Name: "ci.example", Suite: checks.SuiteOffline, Run: run}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(checks.Check{Name: "smoke.example", Suite: checks.SuiteSmoke, Run: run}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(checks.Check{Name: "conf.example", Suite: checks.SuiteConformance, Run: run}); err != nil {
		t.Fatal(err)
	}
	bad := []checks.Check{
		{Name: "ci.example", Suite: checks.SuiteOffline, Run: run},       // duplicate
		{Name: "ci.Example", Suite: checks.SuiteOffline, Run: run},       // bad name
		{Name: "smoke.other", Suite: checks.SuiteOffline, Run: run},      // prefix does not match suite
		{Name: "conf.other", Suite: checks.SuiteSmoke, Run: run},         // prefix does not match suite
		{Name: "ci.other", Suite: checks.SuiteOffline},                   // no run function
		{Name: "lab.other", Suite: checks.SuiteConformance, Run: run},    // unknown prefix
		{Name: "ci.trailing-", Suite: checks.SuiteOffline, Run: run},     // bad name
		{Name: "smoke.double--dash", Suite: checks.SuiteSmoke, Run: run}, // bad name
		{Name: "conf.x", Suite: checks.Suite("conformance2"), Run: run},  // unknown suite
		{Name: "ci.under_score", Suite: checks.SuiteOffline, Run: run},   // bad name
		{Name: "", Suite: checks.SuiteOffline, Run: run},                 // empty
		{Name: "smoke.ok.dotted", Suite: checks.SuiteSmoke, Run: run},    // dot in the name part
		{Name: "smoke.-lead", Suite: checks.SuiteSmoke, Run: run},        // leading hyphen
		{Name: "ci.x", Suite: checks.SuiteSmoke, Run: run},               // ci in smoke
		{Name: "smoke.x", Suite: checks.SuiteConformance, Run: run},      // smoke in conformance
	}
	for _, c := range bad {
		if err := reg.Register(c); err == nil {
			t.Errorf("registration of %q (suite %q) accepted", c.Name, c.Suite)
		}
	}
	if _, ok := reg.Lookup("ci.example"); !ok {
		t.Error("ci.example not found")
	}
	if _, ok := reg.Lookup("ci.missing"); ok {
		t.Error("ci.missing found")
	}
	if got := len(reg.BySuite(checks.SuiteOffline)); got != 1 {
		t.Errorf("offline checks: got %d, want 1", got)
	}
	names := []string{}
	for _, c := range reg.All() {
		names = append(names, c.Name)
	}
	if !sort.StringsAreSorted(names) || len(names) != 3 {
		t.Errorf("All: got %v, want three names in order", names)
	}
}

func TestUnreachableTargetIsError(t *testing.T) {
	// Reserve a port and close it, so that nothing listens on it.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()

	c := checks.Check{
		Name:  "smoke.reach",
		Suite: checks.SuiteSmoke,
		Run: func(ctx context.Context, env *checks.Env) (checks.Report, error) {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/", nil)
			resp, err := env.HTTPClient().Do(req)
			if err != nil {
				return checks.Report{}, checks.Unreachable("gateway", err)
			}
			_ = resp.Body.Close()
			return checks.Report{Verdict: checks.Pass}, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r := checks.Execute(ctx, c, &checks.Env{})
	if r.Verdict != checks.Error {
		t.Fatalf("verdict: got %s, want error", r.Verdict)
	}
	if r.Verdict.Passing() {
		t.Fatal("error counts as passing")
	}
	if len(r.Observations) == 0 {
		t.Fatal("no observation names the unreachable target")
	}
	validateResult(t, r)
}

func TestPanicIsError(t *testing.T) {
	c := checks.Check{Name: "ci.panics", Suite: checks.SuiteOffline, Run: func(context.Context, *checks.Env) (checks.Report, error) {
		panic("broken")
	}}
	if r := checks.Execute(context.Background(), c, &checks.Env{}); r.Verdict != checks.Error {
		t.Fatalf("verdict: got %s, want error", r.Verdict)
	}
}

func TestInvalidReportVerdictIsError(t *testing.T) {
	c := checks.Check{Name: "ci.odd", Suite: checks.SuiteOffline, Run: func(context.Context, *checks.Env) (checks.Report, error) {
		return checks.Report{Verdict: checks.Error}, nil
	}}
	if r := checks.Execute(context.Background(), c, &checks.Env{}); r.Verdict != checks.Error {
		t.Fatalf("verdict: got %s, want error", r.Verdict)
	}
	c.Run = func(context.Context, *checks.Env) (checks.Report, error) { return checks.Report{}, nil }
	if r := checks.Execute(context.Background(), c, &checks.Env{}); r.Verdict != checks.Error {
		t.Fatalf("empty verdict: got %s, want error", r.Verdict)
	}
}

func TestSmokeVerdict(t *testing.T) {
	r := func(v checks.Verdict) checks.Result {
		return checks.Result{Name: "smoke.x", Suite: checks.SuiteSmoke, Verdict: v}
	}
	cases := []struct {
		in   []checks.Result
		want checks.Verdict
	}{
		{[]checks.Result{r(checks.Pass), r(checks.Pass)}, checks.Pass},
		{[]checks.Result{r(checks.Pass), r(checks.Fail)}, checks.Fail},
		{[]checks.Result{r(checks.Pass), r(checks.Error)}, checks.Fail},
		{nil, checks.Fail},
	}
	for i, c := range cases {
		s := checks.Summarize(c.in)
		if s.Verdict != c.want {
			t.Errorf("case %d: got %s, want %s", i, s.Verdict, c.want)
		}
		if len(s.Checks) != len(c.in) {
			t.Errorf("case %d: checks not kept", i)
		}
	}
}
