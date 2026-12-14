// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package storage_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// With the lab zone, evidence-writer and export-reader also trust access
// tokens of realm officina whose groups claim holds officina-admin: the
// deployer assumes them with the signed-in operator's token. No other role
// changes, and no other platform role is trusted.
func TestDeployerRolesTrustTheAdministratorsToken(t *testing.T) {
	plain := newRGW()
	run(t, config(true), plain, &fakeStore{})
	withZone := newRGW()
	cfg := config(true)
	cfg.KeycloakZone = "lab1.example.org"
	run(t, cfg, withZone, &fakeStore{})

	host := "keycloak.lab1.example.org/realms/officina"
	for _, name := range []string{"evidence-writer", "export-reader"} {
		r := withZone.roles[name]
		if len(r.Trust.Statement) != 2 {
			t.Fatalf("%s: %d trust statements; want the service account and the identity provider", name, len(r.Trust.Statement))
		}
		if !reflect.DeepEqual(r.Trust.Statement[0], plain.roles[name].Trust.Statement[0]) {
			t.Errorf("%s: the service-account statement changed", name)
		}
		st := r.Trust.Statement[1]
		if st.Effect != "Allow" || !slices.Equal(st.Principal["Federated"], []string{"arn:aws:iam:::oidc-provider/" + host}) ||
			!slices.Equal(st.Action, []string{"sts:AssumeRoleWithWebIdentity"}) {
			t.Errorf("%s: identity provider statement %+v", name, st)
		}
		groups := st.Condition["ForAnyValue:StringEquals"][host+":groups"]
		if !slices.Equal(groups, []string{"officina-admin"}) || len(st.Condition["ForAnyValue:StringEquals"]) != 1 {
			t.Errorf("%s: condition %v; want the officina-admin group only", name, st.Condition)
		}
		if !reflect.DeepEqual(r.Policy, plain.roles[name].Policy) || r.MaxSessionDuration != plain.roles[name].MaxSessionDuration {
			t.Errorf("%s: permissions or session changed", name)
		}
	}
	for _, name := range []string{"argo-artifacts-rw", "worm-probe", "conformance-writer"} { //nolint:misspell // fixed role name
		if !reflect.DeepEqual(withZone.roles[name], plain.roles[name]) {
			t.Errorf("%s changed with the lab zone", name)
		}
	}
	// A second run with the same zone changes nothing.
	res := run(t, cfg, withZone, &fakeStore{})
	for _, o := range res.Summary.Objects() {
		if o.Kind == "role" {
			t.Errorf("second run changed %s", o.Name)
		}
	}
	// Without the zone the roles trust the service account only.
	if n := len(plain.roles["evidence-writer"].Trust.Statement); n != 1 {
		t.Errorf("without the zone: %d trust statements", n)
	}
	// Moving from no zone to a zone updates both roles in place.
	res = run(t, cfg, plain, &fakeStore{})
	var updated []string
	for _, o := range res.Summary.Objects() {
		if o.Kind == "role" && o.Action == "updated" {
			updated = append(updated, o.Name)
		}
	}
	if slices.Sort(updated); !slices.Equal(updated, []string{"evidence-writer", "export-reader"}) {
		t.Errorf("updated roles %v", updated)
	}
	_ = storage.Config{}
}

// On a test lab the identity provider also signs the conformance runner's
// client in; evidence-writer and export-reader then accept only tokens
// issued to the deployer's client (claim azp). Elsewhere the provider trusts
// the deployer's client only and the statement keeps the group condition
// alone.
func TestDeployerRolesAcceptOnlyTheDeployerClientOnTestLabs(t *testing.T) {
	host := "keycloak.lab1.example.org/realms/officina"
	for _, conformance := range []bool{true, false} {
		rgw := newRGW()
		cfg := config(conformance)
		cfg.KeycloakZone = "lab1.example.org"
		run(t, cfg, rgw, &fakeStore{})
		for _, name := range []string{"evidence-writer", "export-reader"} {
			st := rgw.roles[name].Trust.Statement[1]
			azp, ok := st.Condition["StringEquals"][host+":azp"]
			switch {
			case conformance && (!slices.Equal(azp, []string{"officina-bootloader"}) || len(st.Condition["StringEquals"]) != 1):
				t.Errorf("test lab, %s: condition %v; want azp officina-bootloader", name, st.Condition)
			case !conformance && (ok || len(st.Condition) != 1):
				t.Errorf("lab without conformance, %s: condition %v; want the group condition only", name, st.Condition)
			}
			if groups := st.Condition["ForAnyValue:StringEquals"][host+":groups"]; !slices.Equal(groups, []string{"officina-admin"}) {
				t.Errorf("conformance %t, %s: groups condition %v", conformance, name, groups)
			}
		}
		// The service-account statement keeps its own conditions.
		if c := rgw.roles["evidence-writer"].Trust.Statement[0].Condition["StringEquals"]; c["keycloak.lab1.example.org/realms/officina:azp"] != nil {
			t.Errorf("service-account statement %v", c)
		}
	}
}
