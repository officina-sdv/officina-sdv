// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

func TestKeyFingerprint(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pub := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	sum := sha256.Sum256(der)
	got, err := openbao.KeyFingerprint(pub)
	if err != nil || got != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Errorf("fingerprint %q %v", got, err)
	}
	if _, err := openbao.KeyFingerprint("not a key"); err == nil {
		t.Error("a non-PEM key passed")
	}
}
