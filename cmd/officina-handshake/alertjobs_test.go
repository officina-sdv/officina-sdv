// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

func TestSubcommandRaiseBreakGlassAlert(t *testing.T) {
	s := requireDispatched(t, "raise-break-glass-alert", "--account", "harbor", "--login-time", "2026-10-30T09:00:00Z", "--address", "10.42.1.17")
	if s.flags.account != "harbor" || s.flags.loginTime != "2026-10-30T09:00:00Z" || s.flags.address != "10.42.1.17" {
		t.Errorf("flags %+v", s.flags)
	}
	spyOn(t, "raise-break-glass-alert")
	if code, _, _ := runSubcommand(t, "raise-break-glass-alert", "--account", "deployer", "--login-time", "2026-10-30T09:00:00Z"); code != 2 {
		t.Errorf("another account: exit %d, want 2", code)
	}
	if code, _, errOut := runSubcommand(t, "raise-break-glass-alert", "--account", "keycloak", "--login-time", "yesterday"); code != 2 || !strings.Contains(errOut, "--login-time") {
		t.Errorf("a bad login time: exit %d, stderr %q", code, errOut)
	}
}

func TestSubcommandReconcileBreakGlass(t *testing.T) { requireDispatched(t, "reconcile-break-glass") }

// The raise job reaches the cluster and reports the failure without a
// secret; the reconciliation needs the registry and the identity provider.
func TestAlertJobsReachTheirTools(t *testing.T) {
	l := newJobLab(t)
	code, out, errOut := l.run("raise-break-glass-alert", "--account=keycloak", "--login-time=2026-10-30T09:00:00Z")
	if code != 1 || !strings.Contains(out, "changes: 0") || !strings.Contains(errOut, "raise-break-glass-alert") {
		t.Errorf("raise: exit %d stdout %q stderr %q", code, out, errOut)
	}
	code, out, errOut = l.run("reconcile-break-glass")
	if code != 1 || !strings.Contains(out, "changes: 0") {
		t.Errorf("reconcile: exit %d stdout %q stderr %q", code, out, errOut)
	}
	requireNoSecret(t, "stderr", errOut)
}
