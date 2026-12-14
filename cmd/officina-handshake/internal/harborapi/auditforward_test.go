// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package harborapi_test

import (
	"context"
	"testing"
)

// The registry forwards its audit log to a syslog endpoint and keeps its
// database copy.
func TestAuditLogForwarding(t *testing.T) {
	f, api := login(t)
	ctx := context.Background()
	f.config["skip_audit_log_database"] = true
	endpoint, keepDB, err := api.AuditForwarding(ctx)
	if err != nil || endpoint != "" || keepDB {
		t.Errorf("initial forwarding %q keep %v %v", endpoint, keepDB, err)
	}
	if err := api.SetAuditForwarding(ctx, "audit-collector.officina-audit-collector.svc:5514"); err != nil {
		t.Fatal(err)
	}
	if f.config["audit_log_forward_endpoint"] != "audit-collector.officina-audit-collector.svc:5514" || f.config["skip_audit_log_database"] != false {
		t.Errorf("configuration %v", f.config)
	}
	endpoint, keepDB, err = api.AuditForwarding(ctx)
	if err != nil || endpoint != "audit-collector.officina-audit-collector.svc:5514" || !keepDB {
		t.Errorf("forwarding %q keep %v %v", endpoint, keepDB, err)
	}
}
