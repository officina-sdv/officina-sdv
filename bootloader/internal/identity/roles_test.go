// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package identity_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
)

// The roles per command of the command-line contract.
func TestRequiredRolesPerCommand(t *testing.T) {
	admin := []string{"officina-admin"}
	both := []string{"officina-admin", "officina-auditor"}
	for op, want := range map[string][]string{
		"plan": admin, "apply": admin, "destroy": admin, "smoke": admin, "recover-unseal-key": admin,
		"break-glass": admin, "alerts-ack": admin,
		"versions": both, "alerts-list": both, "login": both,
	} {
		if got := identity.RequiredRoles(op); !slices.Equal(got, want) {
			t.Errorf("%s: required roles %v, want %v", op, got, want)
		}
	}
	if got := identity.RequiredRoles("unknown"); len(got) != 1 || got[0] != "officina-admin" {
		t.Errorf("an unknown command requires %v, want officina-admin", got)
	}
}

func signIn(t *testing.T, username string, groups ...string) *identity.Session {
	t.Helper()
	k := newFakeKeycloak(t, username, groups...)
	s, err := flow(k, &bytes.Buffer{}, t.TempDir()).SignIn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestRoleCheck(t *testing.T) {
	for _, c := range []struct {
		groups  []string
		allowed []string
	}{
		{[]string{"officina-admin"}, []string{"plan", "apply", "destroy", "versions", "smoke", "recover-unseal-key", "break-glass", "alerts-list", "alerts-ack", "login"}},
		{[]string{"officina-auditor"}, []string{"versions", "alerts-list", "login"}},
		{[]string{"officina-viewer"}, nil},
		{[]string{"officina-developer", "some-other-group"}, nil},
		{nil, nil},
	} {
		s := signIn(t, "user", c.groups...)
		checker := identity.SessionRoles{Session: s}
		for _, op := range []string{"plan", "apply", "destroy", "versions", "smoke", "recover-unseal-key", "break-glass", "alerts-list", "alerts-ack", "login"} {
			err := checker.Check(context.Background(), op)
			if slices.Contains(c.allowed, op) != (err == nil) {
				t.Errorf("groups %v, %s: error %v", c.groups, op, err)
			}
			var ex interface{ ExitCode() int }
			if err != nil && (!errors.As(err, &ex) || ex.ExitCode() != 9) {
				t.Errorf("groups %v, %s: refusal %v does not exit 9", c.groups, op, err)
			}
		}
	}
}

func TestAuditorPlanMessage(t *testing.T) {
	s := signIn(t, "carol", "officina-auditor")
	err := identity.SessionRoles{Session: s}.Check(context.Background(), "plan")
	if err == nil || err.Error() != "plan requires the platform role officina-admin; you have officina-auditor" {
		t.Fatalf("error %v", err)
	}
}

// The gate runs the role check first and records a refusal as a denied
// event of the run; the command runs nothing else when it refuses.
func TestGateRecordsADeniedEvent(t *testing.T) {
	s := signIn(t, "carol", "officina-auditor")
	run := audit.Run{ID: "01JRUN", Operation: "plan", Target: "lab1", Operator: audit.Operator{Username: "carol", Verified: true}}
	var recorded []audit.Event
	record := func(e audit.Event) error { recorded = append(recorded, e); return nil }
	err := identity.Gate(context.Background(), identity.SessionRoles{Session: s}, run, time.Now(), record)
	if err == nil {
		t.Fatal("the gate let the auditor's plan through")
	}
	if len(recorded) != 1 || recorded[0].Result != audit.ResultDenied || recorded[0].What.Action != "deployer.plan" || !recorded[0].Who.Verified {
		t.Fatalf("recorded %+v, want one denied deployer.plan event", recorded)
	}
	recorded = nil
	run.Operation = "versions"
	if err := identity.Gate(context.Background(), identity.SessionRoles{Session: s}, run, time.Now(), record); err != nil || len(recorded) != 0 {
		t.Errorf("versions as auditor: %v, recorded %v", err, recorded)
	}
}

type loginRecord struct {
	result  string
	details map[string]any
}

func login(t *testing.T, username string, groups []string, opts identity.LoginOptions) (stdout, stderr string, rec []loginRecord, k *fakeKeycloak, dir string, err error) {
	t.Helper()
	k = newFakeKeycloak(t, username, groups...)
	dir = t.TempDir()
	var out, errOut bytes.Buffer
	f := flow(k, &errOut, dir)
	err = identity.Login(context.Background(), f, opts, &out, &errOut, func(result string, details map[string]any) {
		rec = append(rec, loginRecord{result, details})
	})
	return out.String(), errOut.String(), rec, k, dir, err
}

func noTokenAnywhere(t *testing.T, k *fakeKeycloak, streams ...string) {
	t.Helper()
	for _, tok := range k.issued {
		for _, part := range append([]string{tok}, strings.Split(tok, ".")...) {
			for _, s := range streams {
				if strings.Contains(s, part) {
					t.Errorf("a stream contains the token or one of its segments")
				}
			}
		}
	}
}

func TestLoginPrintsIdentityAndRoles(t *testing.T) {
	for _, role := range []string{"officina-admin", "officina-auditor"} {
		stdout, stderr, rec, k, _, err := login(t, "alice", []string{role}, identity.LoginOptions{})
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		if !strings.Contains(stdout, "alice") || !strings.Contains(stdout, role) {
			t.Errorf("%s: stdout %q", role, stdout)
		}
		noTokenAnywhere(t, k, stdout, stderr)
		if len(rec) != 1 || rec[0].result != audit.ResultSuccess {
			t.Errorf("%s: audit records %+v", role, rec)
		}
	}
}

func TestLoginPrintToken(t *testing.T) {
	stdout, stderr, rec, k, dir, err := login(t, "carol", []string{"officina-auditor"}, identity.LoginOptions{PrintToken: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(k.issued) != 1 || stdout != k.issued[0]+"\n" {
		t.Errorf("stdout %q, want only the access token", stdout)
	}
	if !strings.Contains(stderr, "WDJB-MJHT") || strings.Contains(stderr, k.issued[0]) {
		t.Errorf("stderr must hold the URL and code and not the token: %q", stderr)
	}
	if f := files(t, dir); len(f) != 0 {
		t.Errorf("print-token left files: %v", f)
	}
	if len(rec) != 1 || rec[0].result != audit.ResultSuccess {
		t.Fatalf("audit records %+v", rec)
	}
	d, _ := json.Marshal(rec[0].details)
	noTokenAnywhere(t, k, string(d))
}

func TestLoginRefusedWithoutAdminOrAuditor(t *testing.T) {
	for _, c := range []struct {
		groups []string
		roles  string
	}{
		{[]string{"officina-viewer"}, "officina-viewer"},
		{[]string{"officina-developer"}, "officina-developer"},
		{[]string{"officina-ci"}, "officina-ci"},
		{nil, "none"},
	} {
		for _, opts := range []identity.LoginOptions{{}, {PrintToken: true}, {JSON: true}, {PrintToken: true, JSON: true}} {
			stdout, stderr, rec, k, dir, err := login(t, "dave", c.groups, opts)
			var ex interface{ ExitCode() int }
			if !errors.As(err, &ex) || ex.ExitCode() != 9 {
				t.Fatalf("%v %+v: error %v, want exit 9", c.groups, opts, err)
			}
			want := "login requires the platform role officina-admin or officina-auditor; you are dave with roles: " + c.roles
			if !opts.JSON {
				if !strings.Contains(stderr, want) || stdout != "" {
					t.Errorf("%v %+v: stderr %q stdout %q", c.groups, opts, stderr, stdout)
				}
			} else {
				var doc struct {
					Error         string   `json:"error"`
					Username      string   `json:"username"`
					Roles         []string `json:"roles"`
					RequiredRoles []string `json:"requiredRoles"`
				}
				if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
					t.Fatalf("%v %+v: JSON refusal %q: %v", c.groups, opts, stdout, err)
				}
				wantRoles := c.groups
				if wantRoles == nil {
					wantRoles = []string{}
				}
				if doc.Error != "role-not-sufficient" || doc.Username != "dave" || !slices.Equal(doc.Roles, wantRoles) ||
					!slices.Equal(doc.RequiredRoles, []string{"officina-admin", "officina-auditor"}) {
					t.Errorf("%v %+v: JSON refusal %+v", c.groups, opts, doc)
				}
			}
			noTokenAnywhere(t, k, stdout, stderr)
			if f := files(t, dir); len(f) != 0 {
				t.Errorf("%v %+v: token file left: %v", c.groups, opts, f)
			}
			if len(rec) != 1 || rec[0].result != audit.ResultDenied {
				t.Errorf("%v %+v: audit records %+v", c.groups, opts, rec)
			}
		}
	}
}
