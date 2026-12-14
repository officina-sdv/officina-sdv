// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package signatures

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
)

// Key sources of the independent verification.
const (
	// SourceStoredRecord is the latest stored installation evidence record.
	SourceStoredRecord = "stored-record"
	// SourceCurrentRun is the header of this run's own evidence record, the
	// source on the first install when no record is stored yet.
	SourceCurrentRun = "current-run"
)

var (
	// ErrNoKeySource reports that neither a stored record nor this run's
	// header holds a signing key.
	ErrNoKeySource = errors.New("no stored evidence record and no signing key in this run's record header")
	// ErrFingerprintMismatch reports that the stored record and this run's
	// header name different signing keys.
	ErrFingerprintMismatch = errors.New("the signing key of the stored evidence record differs from this run's")
)

// Header is the part of an evidence record header the key source reads.
type Header struct {
	SigningPublicKey      string `json:"signingPublicKey,omitempty"`
	SigningKeyFingerprint string `json:"signingKeyFingerprint,omitempty"`
}

// StoredRecord is a stored evidence record: its object key and header.
type StoredRecord struct {
	Key    string
	Header Header
}

// Key is the public key used for the independent verification.
type Key struct {
	PEM         string
	Fingerprint string
	Source      string
	// RecordKey is the object key of the stored record, when that is the source.
	RecordKey string
}

// Fingerprint returns "sha256:<hex>" of the DER encoding of a PEM public key.
func Fingerprint(publicKeyPEM string) (string, error) {
	b, _ := pem.Decode([]byte(publicKeyPEM))
	if b == nil || b.Type != "PUBLIC KEY" {
		return "", errors.New("not a PEM public key")
	}
	sum := sha256.Sum256(b.Bytes)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// verified returns the header's fingerprint after checking that it is the
// fingerprint of the header's key.
func (h Header) verified(what string) (string, error) {
	fp, err := Fingerprint(h.SigningPublicKey)
	if err != nil {
		return "", fmt.Errorf("%s: signing key: %w", what, err)
	}
	if h.SigningKeyFingerprint != fp {
		return "", fmt.Errorf("%s: recorded fingerprint %s is not the fingerprint %s of its key", what, h.SigningKeyFingerprint, fp)
	}
	return fp, nil
}

// SelectKey chooses the key of the independent verification: the latest
// stored record's key when one is stored, else the key in this run's record
// header. When both exist their fingerprints must be equal. current is nil
// when the caller has no record of its own (the conformance runner). The key
// is never read from the cluster.
func SelectKey(stored *StoredRecord, current *Header) (Key, error) {
	if stored == nil {
		if current == nil || current.SigningPublicKey == "" {
			return Key{}, ErrNoKeySource
		}
		fp, err := current.verified("this run's record header")
		if err != nil {
			return Key{}, err
		}
		return Key{PEM: current.SigningPublicKey, Fingerprint: fp, Source: SourceCurrentRun}, nil
	}
	fp, err := stored.Header.verified("stored record " + stored.Key)
	if err != nil {
		return Key{}, err
	}
	if current != nil {
		if current.SigningPublicKey == "" {
			return Key{}, errors.New("this run's record header holds no signing key")
		}
		cur, err := current.verified("this run's record header")
		if err != nil {
			return Key{}, err
		}
		if cur != fp {
			return Key{}, fmt.Errorf("%w: stored %s, this run %s", ErrFingerprintMismatch, fp, cur)
		}
	}
	return Key{PEM: stored.Header.SigningPublicKey, Fingerprint: fp, Source: SourceStoredRecord, RecordKey: stored.Key}, nil
}
