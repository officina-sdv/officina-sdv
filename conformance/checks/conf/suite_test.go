// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package conf

import (
	"context"
	"reflect"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

func TestSuiteRegistersEveryScenario(t *testing.T) {
	want := []string{
		"conf.argo-server-sso", "conf.argocd-sso", "conf.artefact-mismatch", "conf.audit-device-redundancy", "conf.ceph-node-loss",
		"conf.cert-renewal", "conf.concurrent", "conf.config-invalid", "conf.destroy-guard", "conf.docs-commands", "conf.drift", "conf.evidence-unavailable",
		"conf.first-admin", "conf.handshake-rerun", "conf.harbor-break-glass", "conf.idempotent", "conf.image-scan-block",
		"conf.install-time", "conf.interrupted", "conf.keycloak-break-glass", "conf.no-secret-leak", "conf.node-remove",
		"conf.operator-auth", "conf.plan-readonly", "conf.pools", "conf.preflight", "conf.restart-all", "conf.s3-gate", "conf.secret-rotation", "conf.test-lab", "conf.unseal-recovery",
	}
	var got []string
	for _, c := range checks.Default.BySuite(checks.SuiteConformance) {
		got = append(got, c.Name)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("registered scenarios =\n%v\nwant\n%v", got, want)
	}
}

func TestEmptyLabIsRed(t *testing.T) {
	for _, c := range Checks() {
		if r := checks.Execute(context.Background(), c, &checks.Env{RunID: "01M6RUN", RepoRoot: "../../.."}); r.Verdict == checks.Pass {
			t.Errorf("%s passed without a lab", c.Name)
		}
	}
}
