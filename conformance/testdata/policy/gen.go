// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package policy holds the admission policy fixtures and creates the
// throwaway signing key that the policy tests sign the "signed" fixture
// images with. The key exists only for the duration of a test.
package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// KeyPair names the files of a throwaway signing key pair.
type KeyPair struct {
	// PrivateKey is an unencrypted PKCS#8 PEM ECDSA P-256 private key (mode 0600),
	// usable with `cosign sign --key` when COSIGN_PASSWORD is empty.
	PrivateKey string
	// PublicKey is the PKIX PEM public key, usable with `cosign verify --key`
	// and in the admission policy's key attestor.
	PublicKey string
	// Fingerprint is "sha256:<hex>" of the DER public key.
	Fingerprint string
}

// GenerateKeyPair writes a new ECDSA P-256 key pair to dir and returns its paths.
// Callers pass a test's temporary directory, so the key never outlives the test.
func GenerateKeyPair(dir string) (KeyPair, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate key: %w", err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return KeyPair{}, fmt.Errorf("marshal private key: %w", err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return KeyPair{}, fmt.Errorf("marshal public key: %w", err)
	}
	kp := KeyPair{
		PrivateKey: filepath.Join(dir, "signing.key"),
		PublicKey:  filepath.Join(dir, "signing.pub"),
	}
	if err := os.WriteFile(kp.PrivateKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}), 0o600); err != nil {
		return KeyPair{}, err
	}
	if err := os.WriteFile(kp.PublicKey, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0o644); err != nil { //nolint:gosec // a public key
		return KeyPair{}, err
	}
	sum := sha256.Sum256(pub)
	kp.Fingerprint = "sha256:" + hex.EncodeToString(sum[:])
	return kp, nil
}

// CosignKey converts the key pair into cosign's own encrypted key format with
// an empty password (`cosign import-key-pair`), and returns the path of the
// cosign private key. Sign with it with COSIGN_PASSWORD set to "".
func CosignKey(kp KeyPair, cosign string) (string, error) {
	prefix := filepath.Join(filepath.Dir(kp.PrivateKey), "cosign")
	cmd := exec.Command(cosign, "import-key-pair", "--key", kp.PrivateKey, "--output-key-prefix", prefix) //nolint:gosec // test tool
	cmd.Env = append(os.Environ(), "COSIGN_PASSWORD=")
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("cosign import-key-pair: %w: %s", err, out)
	}
	return prefix + ".key", nil
}
