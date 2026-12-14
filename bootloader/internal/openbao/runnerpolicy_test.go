// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

// The runner's policy stays metadata-only; it may change the custom
// metadata of the S3 store keys only (the re-run scenario ages their
// rotatedAt), and nothing else.
func TestRunnerPolicyMetadataOnly(t *testing.T) {
	p := openbao.RunnerPolicy()
	if !policyAllows(p, "kv/metadata/officina/rgw/audit-collector", "update") {
		t.Error("the runner cannot set the metadata of the S3 store keys")
	}
	for _, path := range []string{"kv/metadata/officina/sso/harbor", "kv/metadata/officina/keycloak/db"} {
		if policyAllows(p, path, "update") || policyAllows(p, path, "create") {
			t.Errorf("the runner may change the metadata of %s", path)
		}
		if !policyAllows(p, path, "read") {
			t.Errorf("the runner cannot read the metadata of %s", path)
		}
	}
	for _, path := range []string{"kv/data/officina/rgw/audit-collector", "kv/data/officina/sso/harbor"} {
		if policyAllows(p, path, "read") || policyAllows(p, path, "update") {
			t.Errorf("the runner may touch the value at %s", path)
		}
	}
	if policyAllows(p, "kv/metadata/officina/rgw/audit-collector", "delete") || policyAllows(p, "kv/destroy/officina/rgw/audit-collector", "update") {
		t.Error("the runner may delete or destroy an S3 store key")
	}
}
