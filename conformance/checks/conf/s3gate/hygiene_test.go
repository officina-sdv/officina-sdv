// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package s3gate

import (
	"bufio"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// hygieneSource records the order of the calls and simulates leftover and
// stuck temporary users.
type hygieneSource struct {
	*fakeSource
	calls     []string
	leftover  []string // users found by the first sweep
	stuck     []string // users the last sweep cannot remove
	running   bool     // the deployer's run Lease has a holder
	subsetErr error
	sweeps    int
}

func (h *hygieneSource) DeployerRunning(context.Context) (bool, error) {
	h.calls = append(h.calls, "deployer-running")
	return h.running, nil
}

func (h *hygieneSource) Sweep(context.Context) ([]string, []string, error) {
	h.calls = append(h.calls, "sweep")
	h.sweeps++
	if h.sweeps == 1 {
		return h.leftover, nil, nil
	}
	return nil, h.stuck, nil
}

func (h *hygieneSource) RunSubset(ctx context.Context, tests []string) (map[string]string, error) {
	h.calls = append(h.calls, "run-subset")
	if h.subsetErr != nil {
		return nil, h.subsetErr
	}
	return h.fakeSource.RunSubset(ctx, tests)
}

func newHygiene() *hygieneSource { return &hygieneSource{fakeSource: newFake()} }

func TestHygieneSweepsBeforeAndAfter(t *testing.T) {
	h := newHygiene()
	h.leftover = []string{UserPrefix + "main-01m6old"}
	rep, err := Evaluate(context.Background(), h)
	if err != nil {
		t.Fatalf("evaluate: %v (%v)", err, rep.Observations)
	}
	want := []string{"deployer-running", "sweep", "run-subset", "sweep"}
	if strings.Join(h.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("calls %v, want %v", h.calls, want)
	}
	hy, ok := rep.Details["hygiene"].(Hygiene)
	if !ok || len(hy.RemovedBefore) != 1 || hy.RemovedBefore[0] != UserPrefix+"main-01m6old" || len(hy.Remaining) != 0 {
		t.Errorf("hygiene details %#v", rep.Details["hygiene"])
	}
}

func TestHygieneRunsAfterAFailingStep(t *testing.T) {
	h := newHygiene()
	h.subsetErr = errors.New("s3-tests did not start")
	if _, err := Evaluate(context.Background(), h); err == nil {
		t.Fatal("a failing step did not make the scenario an error")
	}
	if h.sweeps != 2 || h.calls[len(h.calls)-1] != "sweep" {
		t.Errorf("calls %v: the hygiene did not run after the failure", h.calls)
	}
}

func TestUserLeftAfterHygieneIsAnError(t *testing.T) {
	h := newHygiene()
	h.stuck = []string{UserPrefix + "alt-01m6"}
	_, err := Evaluate(context.Background(), h)
	if err == nil || !strings.Contains(err.Error(), UserPrefix+"alt-01m6") {
		t.Fatalf("err %v, want an error naming the user that is left", err)
	}
}

func TestRefusedWhileDeployerRuns(t *testing.T) {
	h := newHygiene()
	h.running = true
	_, err := Evaluate(context.Background(), h)
	if err == nil || !strings.Contains(err.Error(), "officina-bootloader-run") {
		t.Fatalf("err %v, want a refusal naming the run Lease", err)
	}
	for _, c := range h.calls {
		if c != "deployer-running" {
			t.Errorf("call %q made while the deployer runs", c)
		}
	}
}

// sections parses an INI document into section -> key -> value, with the
// DEFAULT section under "DEFAULT".
func sections(t *testing.T, ini string) map[string]map[string]string {
	t.Helper()
	out := map[string]map[string]string{}
	cur := ""
	sc := bufio.NewScanner(strings.NewReader(ini))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
		case strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]"):
			cur = strings.TrimSuffix(strings.TrimPrefix(l, "["), "]")
			out[cur] = map[string]string{}
		default:
			k, v, ok := strings.Cut(l, "=")
			if !ok || cur == "" {
				t.Fatalf("line %q outside a section or without a value", l)
			}
			out[cur][strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func TestTestsConfigSections(t *testing.T) {
	main := TestUser{UID: UserPrefix + "main-01m6", Key: labkit.Credentials{AccessKeyID: "MAINKEY", SecretAccessKey: "mainsecret"}}
	alt := TestUser{UID: UserPrefix + "alt-01m6", Key: labkit.Credentials{AccessKeyID: "ALTKEY", SecretAccessKey: "altsecret"}}
	s := sections(t, TestsConfig("s3.lab1.example.org", main, alt))

	d := s["DEFAULT"]
	if d["host"] != "s3.lab1.example.org" || d["port"] != "443" || d["is_secure"] != "yes" || d["ssl_verify"] != "yes" {
		t.Errorf("DEFAULT %v", d)
	}
	if p := s["fixtures"]["bucket prefix"]; !strings.HasPrefix(p, UserPrefix) {
		t.Errorf("bucket prefix %q", p)
	}
	// Every section the locked s3-tests reads without a fallback.
	required := map[string][]string{
		"s3 main":      {"access_key", "secret_key", "display_name", "user_id", "email"},
		"s3 alt":       {"access_key", "secret_key", "display_name", "user_id", "email"},
		"s3 tenant":    {"access_key", "secret_key", "display_name", "user_id", "email", "tenant"},
		"iam":          {"access_key", "secret_key", "display_name", "user_id", "email"},
		"iam root":     {"access_key", "secret_key", "user_id", "email"},
		"iam alt root": {"access_key", "secret_key", "user_id", "email"},
	}
	keys := map[string]string{"MAINKEY": "mainsecret", "ALTKEY": "altsecret"}
	for sec, fields := range required {
		got, ok := s[sec]
		if !ok {
			t.Errorf("section [%s] missing", sec)
			continue
		}
		for _, f := range fields {
			if got[f] == "" {
				t.Errorf("[%s] %s missing", sec, f)
			}
		}
		if secret, ok := keys[got["access_key"]]; !ok || got["secret_key"] != secret {
			t.Errorf("[%s] uses a key that is not one of the two temporary users' keys", sec)
		}
		if uid := got["user_id"]; !strings.HasPrefix(uid, UserPrefix) {
			t.Errorf("[%s] user_id %q is not a temporary user", sec, uid)
		}
	}
	// The suite's teardown deletes every IAM role and OIDC provider its iam
	// user can list: that user must be a temporary user without admin rights.
	if s["iam"]["access_key"] != "MAINKEY" {
		t.Errorf("[iam] access key %q, want the main temporary user's", s["iam"]["access_key"])
	}
}
