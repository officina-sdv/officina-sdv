// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo/buildinfotest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/identity"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/testsupport/fakes3"
)

// stsKey names the access key the fake STS grants for a role, so that each
// S3 request shows which role signed it.
func stsKey(roleARN string) string {
	return "STS" + strings.ToUpper(strings.ReplaceAll(strings.TrimPrefix(roleARN, "arn:aws:iam:::role/"), "-", ""))
}

// operatorStore makes the fake store's STS grant every role to the given
// operator token only.
func operatorStore(t *testing.T, e *labEnv, token string) {
	t.Helper()
	e.store.SetSTS(func(c fakes3.STSCall) (fakes3.STSCredentials, error) {
		if c.Token != token {
			return fakes3.STSCredentials{}, errors.New("unknown token")
		}
		return fakes3.STSCredentials{AccessKey: stsKey(c.RoleARN), SecretKey: "sts-secret", SessionToken: "sts-session"}, nil
	})
}

// requireOnlyRoleKeys checks that every S3 request was signed with
// credentials the STS granted, never with a static key.
func requireOnlyRoleKeys(t *testing.T, e *labEnv) {
	t.Helper()
	for _, r := range e.store.Requests() {
		if !strings.HasPrefix(r.AccessKey, "STS") {
			t.Errorf("%s %s/%s signed with %q, not with assumed role credentials", r.Method, r.Bucket, r.Key, r.AccessKey)
		}
	}
}

func assumedRoles(e *labEnv, token string) map[string]int {
	out := map[string]int{}
	for _, c := range e.store.STSCalls() {
		if c.Token == token {
			out[strings.TrimPrefix(c.RoleARN, "arn:aws:iam:::role/")]++
		}
	}
	return out
}

// apply stores its evidence record through evidence-writer, assumed with
// the signed-in operator's access token; the token is gone from the run
// directory when the command ends.
func TestApplyStoresTheRecordWithTheOperatorsToken(t *testing.T) {
	repoLayout(t)
	e, token, dir := loginEnv(t, []string{"/officina-admin"})
	e.operatorSignIn = true
	id := buildinfotest.Verified(t)
	e.identity = &id
	e.signatures = signedEverywhere{}
	publishSigningKey(t, e)
	operatorStore(t, e, token)
	r := e.runApply(fullStages(&stageLog{}))
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	// The record of an earlier run, pending on the state volume, and this
	// run's record.
	if keys := e.store.Keys("officina-evidence", "records/"); len(keys) != 2 {
		t.Fatalf("records %v; stderr %s", keys, r.stderr)
	}
	roles := assumedRoles(e, token)
	if roles["evidence-writer"] != 1 || len(roles) != 1 {
		t.Errorf("assumed roles %v, want evidence-writer once (cached for the run)", roles)
	}
	requireOnlyRoleKeys(t, e)
	if strings.Contains(r.stdout+r.stderr, token) || strings.Contains(r.stdout+r.stderr, "sts-secret") {
		t.Error("a token or a secret key reached the output")
	}
	requireNoToken(t, dir)
}

// destroy reads both buckets through export-reader, assumed with the
// operator's token, and stores a pending record through evidence-writer
// before the export.
func TestDestroyReadsTheBucketsWithTheOperatorsToken(t *testing.T) {
	repoLayout(t)
	e, token, dir := loginEnv(t, []string{"/officina-admin"})
	e.operatorSignIn = true
	operatorStore(t, e, token)
	e.store.Put("officina-audit", "audit/deployer/2026/10/29/01JBQ7A0B1C2D3E4F5G6H7J8K9.ndjson", []byte(`{"action":"deployer.run-start"}`+"\n"))
	e.writeState("install-state.json", []byte(`{"labName":"lab1","firstPlanAt":"2026-10-29T08:00:00Z"}`))
	r := e.run("destroy", "--confirm-lab", "lab1", "--export-to", "/export")
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	if roles := assumedRoles(e, token); roles["export-reader"] != 1 {
		t.Errorf("assumed roles %v, want export-reader once", roles)
	}
	requireOnlyRoleKeys(t, e)
	if e.resets != 1 {
		t.Errorf("resets %d", e.resets)
	}
	requireNoToken(t, dir)
}

// Without a verified operator the run has no object store access: the
// record stays pending and nothing reaches the STS.
func TestNoObjectStoreAccessWithoutAVerifiedOperator(t *testing.T) {
	tok := &operatorToken{}
	access := newObjectStoreAccess("http://127.0.0.1:0", nil, tok.token, nil)
	if _, err := access.credentials(context.Background(), "evidence-writer"); !errors.Is(err, errNoOperatorToken) {
		t.Errorf("credentials without a sign-in: %v", err)
	}
}

// The device sign-in keeps the session for the run: the access token is the
// web identity of the object store roles until the command ends.
func TestSignInKeepsTheTokenForTheRun(t *testing.T) {
	srv, token := fakeDevice(t, "jdoe", []string{"/officina-admin"})
	dir := t.TempDir()
	d := deps{deviceFlow: func(string, string) *identity.DeviceFlow {
		return &identity.DeviceFlow{Issuer: srv.URL + "/realms/officina", ClientID: deployerClient, HTTP: srv.Client(),
			TokenDir: dir, PollInterval: time.Millisecond}
	}}
	fillDefaults(&d)
	tok := &operatorToken{}
	op, err := labSignIn(d, "lab1.example.org", "/nonexistent/ca.crt", "01RUN", func() bool { return true }, tok)(context.Background())
	if err != nil || !op.Verified || op.Username != "jdoe" {
		t.Fatalf("sign-in %+v, %v", op, err)
	}
	got, err := tok.token(context.Background())
	if err != nil || got != token {
		t.Errorf("token %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "token")); err != nil {
		t.Errorf("the token file is not kept during the run: %v", err)
	}
	if err := tok.close(); err != nil {
		t.Fatal(err)
	}
	requireNoToken(t, dir)
	if _, err := tok.token(context.Background()); !errors.Is(err, errNoOperatorToken) {
		t.Errorf("token after the end of the command: %v", err)
	}
}

// wire reaches the object store at s3.<zone> with credentials assumed from
// the operator's token, and with nothing else.
func TestWireReachesTheObjectStoreWithTheOperatorToken(t *testing.T) {
	repoLayout(t)
	e := newLabEnv(t, "fresh", true)
	d := deps{fsRoot: e.root, transport: e.ssh}
	if err := wire(&d, labConfig(t), s3RunID); err != nil {
		t.Fatal(err)
	}
	if d.s3Endpoint != "https://s3.lab1.example.org" {
		t.Errorf("endpoint %q", d.s3Endpoint)
	}
	if d.s3Credentials == nil || d.s3RoleCredentials == nil || d.operatorToken == nil {
		t.Fatal("object store access left unwired")
	}
	if _, err := d.s3Credentials(context.Background()); !errors.Is(err, errNoOperatorToken) {
		t.Errorf("evidence-writer before a sign-in: %v", err)
	}
	if _, err := d.s3RoleCredentials(context.Background(), "export-reader"); !errors.Is(err, errNoOperatorToken) {
		t.Errorf("export-reader before a sign-in: %v", err)
	}
}
