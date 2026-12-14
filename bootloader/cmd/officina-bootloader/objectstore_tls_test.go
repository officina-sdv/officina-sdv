// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo/buildinfotest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/testsupport/fakes3"
)

// labSignedCertificate returns a server certificate for 127.0.0.1 signed by
// the lab CA the configuration names, as the lab's gateway presents one.
func labSignedCertificate(t *testing.T, e *labEnv) tls.Certificate {
	t.Helper()
	caPEM, err := os.ReadFile(filepath.Join(e.root, "etc/officina/ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(e.root, "run/secrets/officina/ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	caBlock, _ := pem.Decode(caPEM)
	keyBlock, _ := pem.Decode(keyPEM)
	if caBlock == nil || keyBlock == nil {
		t.Fatal("lab CA files are not PEM")
	}
	ca, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "s3.lab1.example.org"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// labTLSStore replaces the fake store by one that serves HTTPS with a
// certificate of the lab CA, which the system trust store does not hold.
func labTLSStore(t *testing.T, e *labEnv) {
	t.Helper()
	e.store = fakes3.NewTLS(t, labSignedCertificate(t, e))
	e.store.CreateBucket("officina-evidence")
	e.store.CreateBucket("officina-audit")
}

// The object store's certificate chains to the lab CA: apply reads the
// newest installation record, uploads the pending record of an earlier run
// and this run's record, and stores its audit events, all through the lab
// CA, as it reaches the store's STS.
func TestApplyReachesTheObjectStoreThroughTheLabCA(t *testing.T) {
	repoLayout(t)
	e, token, _ := loginEnv(t, []string{"/officina-admin"})
	e.operatorSignIn = true
	id := buildinfotest.Verified(t)
	e.identity = &id
	e.signatures = signedEverywhere{}
	publishSigningKey(t, e)
	labTLSStore(t, e)
	operatorStore(t, e, token)
	r := e.runApply(fullStages(&stageLog{}))
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	if strings.Contains(r.stderr, "certificate") {
		t.Errorf("a store request failed the TLS check; stderr %s", r.stderr)
	}
	if keys := e.store.Keys("officina-evidence", "records/"); len(keys) != 2 {
		t.Errorf("records %v, want the pending record and this run's; stderr %s", keys, r.stderr)
	}
	if keys := e.store.Keys("officina-audit", "audit/deployer/"); len(keys) == 0 {
		t.Errorf("no audit events stored; stderr %s", r.stderr)
	}
	listed := false
	for _, q := range e.store.Requests() {
		if q.Bucket == "officina-evidence" && q.Key == "" && strings.Contains(q.Query, "list-type=2") {
			listed = true
		}
	}
	if !listed {
		t.Error("the newest installation record was not looked up")
	}
}

// destroy reads both buckets through export-reader over the lab CA.
func TestDestroyReadsTheObjectStoreThroughTheLabCA(t *testing.T) {
	repoLayout(t)
	e, token, _ := loginEnv(t, []string{"/officina-admin"})
	e.operatorSignIn = true
	labTLSStore(t, e)
	operatorStore(t, e, token)
	e.store.Put("officina-audit", "audit/deployer/2026/10/29/01JBQ7A0B1C2D3E4F5G6H7J8K9.ndjson", []byte(`{"action":"deployer.run-start"}`+"\n"))
	e.writeState("install-state.json", []byte(`{"labName":"lab1","firstPlanAt":"2026-10-29T08:00:00Z"}`))
	r := e.run("destroy", "--confirm-lab", "lab1", "--export-to", "/export")
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	if e.resets != 1 {
		t.Errorf("resets %d; stderr %s", e.resets, r.stderr)
	}
}
