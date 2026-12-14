// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

// The CI robot pull Secrets' store logs in with its own role, whose policy
// reads only the robot paths; the general store's policy denies them.
func TestRobotStoreRoleReadsOnlyTheRobotPaths(t *testing.T) {
	e := newSetupEnv(t)
	runSetupWith(t, e, "run1", false)
	r := e.bao.roles["external-secrets-robots"]
	if r == nil {
		t.Fatal("role external-secrets-robots missing")
	}
	if got := strList(r["bound_service_account_names"]); !slices.Equal(got, []string{"external-secrets"}) {
		t.Errorf("service accounts %v", got)
	}
	if got := strList(r["bound_service_account_namespaces"]); !slices.Equal(got, []string{"external-secrets"}) {
		t.Errorf("namespaces %v", got)
	}
	if got := strList(r["token_policies"]); !slices.Equal(got, []string{"external-secrets-robots"}) {
		t.Errorf("policies %v", got)
	}
	pol := openbao.Policies()
	robots := pol["external-secrets-robots"]
	for _, line := range strings.Split(robots, "\n") {
		if strings.HasPrefix(line, "path ") && !strings.Contains(line, "officina/harbor/robots/*") {
			t.Errorf("robot store policy reaches %s", line)
		}
	}
	if !strings.Contains(robots, `path "kv/data/officina/harbor/robots/*"`) {
		t.Errorf("robot store policy does not read the robot paths:\n%s", robots)
	}
	if !strings.Contains(pol["external-secrets"], `path "kv/data/officina/harbor/robots/*" {`+"\n"+`  capabilities = ["deny"]`) {
		t.Errorf("the general store's policy does not deny the robot paths:\n%s", pol["external-secrets"])
	}
}
