// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package signatures

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// fakeCosign verifies only when it trusts the lab CA and holds the run's
// registry account, as cosign needs to read the lab registry; otherwise it
// fails with cosign's kind of message.
const fakeCosign = `#!/bin/sh
if [ -z "$SSL_CERT_FILE" ] || ! grep -q LAB-CA "$SSL_CERT_FILE"; then
  echo "Error: GET https://harbor.lab1.example.org/v2/: tls: failed to verify certificate: x509: certificate signed by unknown authority" >&2
  exit 1
fi
if ! grep -q "$WANT_AUTH" "$DOCKER_CONFIG/config.json" 2>/dev/null; then
  echo "Error: GET https://harbor.lab1.example.org/v2/officina-mirror/x/manifests/sha256:1: UNAUTHORIZED" >&2
  exit 1
fi
case "$*" in *--key*) ;; *) echo "Error: no key" >&2; exit 1 ;; esac
echo "Error: no matching signatures: invalid signature when validating ASN.1 encoded signature" >&2
[ "$VERIFIES" = yes ] && exit 0
exit 1
`

func cosignSource(t *testing.T) *LabSource {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "cosign")
	if err := os.WriteFile(bin, []byte(fakeCosign), 0o700); err != nil { //nolint:gosec // a test tool
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "lab-ca.crt")
	if err := os.WriteFile(ca, []byte("LAB-CA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WANT_AUTH", base64.StdEncoding.EncodeToString([]byte("robot$reader:secret")))
	return &LabSource{Cosign: bin, CAFile: ca, Mirror: "harbor.lab1.example.org/officina-mirror",
		Harbor: &labkit.Harbor{URL: "https://harbor.lab1.example.org", User: "robot$reader", Password: "secret"}}
}

// The independent verification reads the lab registry with cosign: it
// trusts the lab CA and uses the run's read-only registry account, like the
// deployer's signer does.
func TestVerifyReadsTheRegistryWithTheLabCAAndTheRunsAccount(t *testing.T) {
	t.Setenv("VERIFIES", "yes")
	ok, err := cosignSource(t).Verify(context.Background(), "-----BEGIN PUBLIC KEY-----\n", "harbor.lab1.example.org/officina-mirror/x@sha256:1")
	if err != nil || !ok {
		t.Fatalf("verified %t, %v; want verified with the lab CA and the run's account", ok, err)
	}
}

// A signature the key does not verify is not verified, and cosign's reason
// is kept for the record.
func TestVerifyKeepsCosignsReason(t *testing.T) {
	t.Setenv("VERIFIES", "no")
	ok, err := cosignSource(t).Verify(context.Background(), "-----BEGIN PUBLIC KEY-----\n", "harbor.lab1.example.org/officina-mirror/x@sha256:1")
	var nv *NotVerifiedError
	if ok || !errors.As(err, &nv) || !strings.Contains(nv.Reason, "no matching signatures") {
		t.Fatalf("verified %t, %v; want not verified with cosign's reason", ok, err)
	}
}

// Evaluate records the reason with the failure and goes on.
func TestEvaluateRecordsWhyTheVerificationFailed(t *testing.T) {
	f, in := lab(t)
	rep, err := Evaluate(context.Background(), reasonSource{f}, in)
	if err != nil {
		t.Fatal(err)
	}
	v := rep.Details["independentVerification"].(Verification)
	if v.Verified || !strings.Contains(v.Reason, "certificate signed by unknown authority") ||
		!strings.Contains(strings.Join(rep.Observations, "\n"), "certificate signed by unknown authority") {
		t.Errorf("verification %+v, observations %v", v, rep.Observations)
	}
}

type reasonSource struct{ *fakeSource }

func (reasonSource) Verify(context.Context, string, string) (bool, error) {
	return false, &NotVerifiedError{Reason: "Error: x509: certificate signed by unknown authority"}
}
