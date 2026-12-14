// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package harbor_test

import (
	"slices"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/harbor"
)

// The registry job makes the registry forward its audit log to the audit
// collector, keeping the database copy, once.
func TestRegistryForwardsItsAuditLog(t *testing.T) {
	const endpoint = "audit-collector.officina-audit-collector.svc:5514"
	e := newEnv()
	e.h.skipAuditDB = true
	e.cfg.AuditEndpoint = endpoint
	res := e.run(t)
	if e.h.auditEndpoint != endpoint || e.h.skipAuditDB {
		t.Errorf("forwarding %q skip database %v", e.h.auditEndpoint, e.h.skipAuditDB)
	}
	if !slices.Contains(res.Changed, "updated setting "+harbor.AuditForwardingSetting) {
		t.Errorf("changes %v lack the audit log forwarding", res.Changed)
	}
	calls := len(e.h.calls)
	if res := e.run(t); res.Changes != 0 || slices.Contains(e.h.calls[calls:], "SetAuditForwarding") {
		t.Errorf("second run: changes %d %v", res.Changes, res.Changed)
	}
}

// Without an endpoint the job does not touch the setting.
func TestRegistryAuditForwardingNeedsAnEndpoint(t *testing.T) {
	e := newEnv()
	e.run(t)
	if slices.Contains(e.h.calls, "SetAuditForwarding") {
		t.Error("the forwarding was set without an endpoint")
	}
}
