// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package signatures

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"testing"
)

// testKey returns a PEM public key and its fingerprint "sha256:<hex of DER>".
func testKey(t *testing.T) (pemKey, fingerprint string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "sha256:" + hex.EncodeToString(sum[:])
}

func TestFingerprintOfPEMKey(t *testing.T) {
	key, want := testKey(t)
	got, err := Fingerprint(key)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("Fingerprint = %s, want %s", got, want)
	}
	if _, err := Fingerprint("not a key"); err == nil {
		t.Error("Fingerprint accepted text that is not a PEM public key")
	}
}

func TestKeyFromStoredRecord(t *testing.T) {
	key, fp := testKey(t)
	stored := &StoredRecord{Key: "records/lab1/2026/11/01M6A.json", Header: Header{SigningPublicKey: key, SigningKeyFingerprint: fp}}
	current := &Header{SigningPublicKey: key, SigningKeyFingerprint: fp}
	got, err := SelectKey(stored, current)
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != SourceStoredRecord || got.PEM != key || got.Fingerprint != fp || got.RecordKey != stored.Key {
		t.Errorf("SelectKey = %+v, want the stored record's key", got)
	}
}

func TestKeyFromStoredRecordWithoutCurrentRun(t *testing.T) {
	// The conformance runner has no record of its own: the stored record is
	// the only source and nothing is compared.
	key, fp := testKey(t)
	stored := &StoredRecord{Key: "records/lab1/2026/11/01M6A.json", Header: Header{SigningPublicKey: key, SigningKeyFingerprint: fp}}
	got, err := SelectKey(stored, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != SourceStoredRecord {
		t.Errorf("Source = %s, want %s", got.Source, SourceStoredRecord)
	}
}

func TestKeyFromCurrentRunOnFirstInstall(t *testing.T) {
	key, fp := testKey(t)
	got, err := SelectKey(nil, &Header{SigningPublicKey: key, SigningKeyFingerprint: fp})
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != SourceCurrentRun || got.PEM != key || got.Fingerprint != fp || got.RecordKey != "" {
		t.Errorf("SelectKey = %+v, want this run's header key", got)
	}
}

func TestFingerprintMismatchBetweenStoredRecordAndCurrentRun(t *testing.T) {
	storedKey, storedFP := testKey(t)
	currentKey, currentFP := testKey(t)
	stored := &StoredRecord{Key: "records/lab1/2026/11/01M6A.json", Header: Header{SigningPublicKey: storedKey, SigningKeyFingerprint: storedFP}}
	_, err := SelectKey(stored, &Header{SigningPublicKey: currentKey, SigningKeyFingerprint: currentFP})
	if !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("SelectKey error = %v, want ErrFingerprintMismatch", err)
	}
}

func TestCurrentRunWithoutKeyWhileRecordStored(t *testing.T) {
	key, fp := testKey(t)
	stored := &StoredRecord{Key: "records/lab1/2026/11/01M6A.json", Header: Header{SigningPublicKey: key, SigningKeyFingerprint: fp}}
	if _, err := SelectKey(stored, &Header{}); err == nil {
		t.Error("SelectKey accepted a current-run header without a signing key")
	}
}

func TestStoredFingerprintMustMatchItsKey(t *testing.T) {
	key, _ := testKey(t)
	_, otherFP := testKey(t)
	stored := &StoredRecord{Key: "records/lab1/2026/11/01M6A.json", Header: Header{SigningPublicKey: key, SigningKeyFingerprint: otherFP}}
	if _, err := SelectKey(stored, nil); err == nil {
		t.Error("SelectKey accepted a stored record whose fingerprint does not match its key")
	}
	if _, err := SelectKey(nil, &Header{SigningPublicKey: key, SigningKeyFingerprint: otherFP}); err == nil {
		t.Error("SelectKey accepted a current-run header whose fingerprint does not match its key")
	}
}

func TestNoKeySource(t *testing.T) {
	if _, err := SelectKey(nil, nil); !errors.Is(err, ErrNoKeySource) {
		t.Errorf("SelectKey(nil, nil) error = %v, want ErrNoKeySource", err)
	}
	if _, err := SelectKey(nil, &Header{}); !errors.Is(err, ErrNoKeySource) {
		t.Errorf("SelectKey(nil, empty header) error = %v, want ErrNoKeySource", err)
	}
}
