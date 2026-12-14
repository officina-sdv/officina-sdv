// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package sts

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// The tokens of the deployer's client probe: the signed-in operator's token
// (client officina-bootloader) and the stable smoke administrator's
// (client officina-conformance).
const (
	operatorToken   = "idp:operator"
	smokeAdminToken = "idp:smoke-officina-admin"
)

// deployerClientStore is what the fake store does with identity-provider
// tokens on the deployer's evidence roles.
type deployerClientStore struct {
	// acceptAdmin makes the roles accept the smoke administrator's token too.
	acceptAdmin bool
	// refuseOperator makes the roles refuse the operator's token.
	refuseOperator bool
	// noOperator is a run without a signed-in operator (the runner's).
	noOperator  bool
	operatorErr error
}

func (f *fakeStore) acceptsDeployerClient(role, token string) bool {
	if role != "evidence-writer" && role != "export-reader" {
		return false
	}
	return (token == operatorToken && !f.client.refuseOperator) || (token == smokeAdminToken && f.client.acceptAdmin)
}

func (f *fakeStore) AdminToken(context.Context) (string, error) {
	if !f.auditor {
		return "", ErrNoIdentityProvider
	}
	return smokeAdminToken, nil
}

func (f *fakeStore) OperatorToken(context.Context) (string, error) {
	if f.client.noOperator {
		return "", nil
	}
	return operatorToken, f.client.operatorErr
}

func observations(rep checks.Report) string { return strings.Join(rep.Observations, "\n") }

// On a test lab the identity provider also signs the conformance runner's
// client in, so the deployer's evidence roles accept only tokens issued to
// the deployer's client: a smoke administrator's token through the runner's
// client is refused, the signed-in operator's token is accepted.
func TestDeployerRolesAcceptOnlyTheDeployerClient(t *testing.T) {
	f := newStore()
	f.auditor = true
	if rep := evaluate(t, f); rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}

	f.client.acceptAdmin = true
	rep := evaluate(t, f)
	for _, role := range []string{"evidence-writer", "export-reader"} {
		if rep.Verdict != checks.Fail || !strings.Contains(observations(rep), "role "+role+" accepted a token of smoke-officina-admin issued to officina-conformance") {
			t.Errorf("admin accepted: verdict %s, %v, want a failure naming %s", rep.Verdict, rep.Observations, role)
		}
	}

	f.client = deployerClientStore{refuseOperator: true}
	rep = evaluate(t, f)
	for _, role := range []string{"evidence-writer", "export-reader"} {
		if rep.Verdict != checks.Fail || !strings.Contains(observations(rep), "role "+role+": the signed-in operator's token was refused") {
			t.Errorf("operator refused: verdict %s, %v, want a failure naming %s", rep.Verdict, rep.Observations, role)
		}
	}

	// A run inside the deployer without its operator's token fails the part
	// and says why.
	f.client = deployerClientStore{operatorErr: errors.New("no signed-in operator")}
	rep = evaluate(t, f)
	if rep.Verdict != checks.Fail || !strings.Contains(observations(rep), "no signed-in operator") {
		t.Errorf("no operator token: verdict %s, %v", rep.Verdict, rep.Observations)
	}

	// The conformance runner has no operator: that probe is recorded as not
	// run, the administrator's refusal still decides.
	f.client = deployerClientStore{noOperator: true}
	rep = evaluate(t, f)
	if rep.Verdict != checks.Pass {
		t.Fatalf("runner: verdict %s: %v", rep.Verdict, rep.Observations)
	}
	probes := rep.Details["deployerClient"].([]ClientProbe)
	if len(probes) != 4 {
		t.Fatalf("deployer-client probes %+v", probes)
	}
	for _, c := range probes {
		switch c.Client {
		case "officina-conformance":
			if c.Assumed || c.Refusal == "" || c.Want != "refused" {
				t.Errorf("administrator probe %+v", c)
			}
		case "officina-bootloader":
			if c.NotRun == "" || c.Assumed {
				t.Errorf("operator probe without an operator %+v", c)
			}
		default:
			t.Errorf("probe %+v", c)
		}
	}
	// A lab without conformance has no such probe.
	rep, err := Evaluate(context.Background(), f, "01RUN", false)
	if err != nil || rep.Details["deployerClient"] != nil {
		t.Errorf("without conformance: %v, %v", rep.Details["deployerClient"], err)
	}
}
