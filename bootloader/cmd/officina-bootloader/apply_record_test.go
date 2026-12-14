// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo/buildinfotest"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/schemas"
)

// signedEverywhere is a signature lookup that finds every reference signed.
type signedEverywhere struct{}

func (signedEverywhere) Signed(context.Context, string) (bool, error) { return true, nil }

// publishSigningKey publishes a platform signing public key in the cluster,
// as stage 3 does, and returns it.
func publishSigningKey(t *testing.T, e *labEnv) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pub := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	_, err = e.kube.CoreV1().ConfigMaps(systemNS).Create(context.Background(), &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: openbao.SigningKeyConfigMap, Namespace: systemNS},
		Data:       map[string]string{openbao.SigningKeyField: pub},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// The completed record is built by the common evidence builder: it
// validates against the record schema and carries the verified deployer
// identity, the platform signing key and the component manifest.
func TestCompletedRecordIsBuiltByTheEvidenceBuilder(t *testing.T) {
	repoLayout(t)
	e := newLabEnv(t, "zero-change", false)
	id := buildinfotest.Verified(t)
	e.identity = &id
	e.signatures = signedEverywhere{}
	pub := publishSigningKey(t, e)
	r := e.runApply(fullStages(&stageLog{}))
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	doc := e.storedRecord(r.stderr)
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.ValidateJSON("evidence-record", data); err != nil {
		t.Fatalf("the record does not validate: %v", err)
	}
	header, _ := doc["header"].(map[string]any)
	if header["deployerDigest"] != id.Digest() || header["deployerImage"] != id.Image() || header["signingPublicKey"] != pub {
		t.Errorf("header %v", header)
	}
	manifest, _ := doc["manifest"].(map[string]any)
	components, _ := manifest["components"].([]any)
	foundDeployer := false
	for _, c := range components {
		if m, _ := c.(map[string]any); m["name"] == "officina-bootloader" && m["digest"] == id.Digest() {
			foundDeployer = true
		}
	}
	if len(components) < 10 || !foundDeployer {
		t.Errorf("manifest has %d components, deployer entry %t", len(components), foundDeployer)
	}
}
