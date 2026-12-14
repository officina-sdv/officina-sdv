// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"testing"
)

func TestGenerateKeyPair(t *testing.T) {
	dir := t.TempDir()
	kp, err := GenerateKeyPair(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(kp.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("private key mode %v, want 0600", st.Mode().Perm())
	}
	privPEM, _ := os.ReadFile(kp.PrivateKey)
	pubPEM, _ := os.ReadFile(kp.PublicKey)
	pb, _ := pem.Decode(privPEM)
	if pb == nil || pb.Type != "PRIVATE KEY" {
		t.Fatal("private key is not a PKCS#8 PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(pb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	priv, ok := k.(*ecdsa.PrivateKey)
	if !ok || priv.Curve != elliptic.P256() {
		t.Fatal("not an ECDSA P-256 key")
	}
	ub, _ := pem.Decode(pubPEM)
	if ub == nil || ub.Type != "PUBLIC KEY" {
		t.Fatal("public key is not a PKIX PEM block")
	}
	pk, err := x509.ParsePKIXPublicKey(ub.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub := pk.(*ecdsa.PublicKey)
	if !pub.Equal(&priv.PublicKey) {
		t.Fatal("public key does not match the private key")
	}
	digest := sha256.Sum256([]byte("payload"))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil || !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Fatal("sign and verify round trip failed")
	}
	if len(kp.Fingerprint) != len("sha256:")+64 {
		t.Errorf("fingerprint %q", kp.Fingerprint)
	}
	other, err := GenerateKeyPair(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if other.Fingerprint == kp.Fingerprint {
		t.Error("two key pairs share a fingerprint")
	}
}

func TestCosignKey(t *testing.T) {
	cosign, err := exec.LookPath("cosign")
	if err != nil {
		t.Skip("cosign not on PATH")
	}
	kp, err := GenerateKeyPair(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, err := CosignKey(kp, cosign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
}
