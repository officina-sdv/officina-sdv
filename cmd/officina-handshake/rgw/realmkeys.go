// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package rgw

import (
	"crypto/sha1" //nolint:gosec // the S3 store names certificates by their SHA-1 thumbprint
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// RealmKeysPath is the path of realm officina's keys document below the
// identity provider's URL.
const RealmKeysPath = "/realms/officina/protocol/openid-connect/certs"

// MaxRealmKeysBytes bounds the keys document the rgw job reads.
const MaxRealmKeysBytes = 1 << 20

// SigningThumbprints returns the SHA-1 thumbprints (lower-case hexadecimal)
// of the certificates of the signing keys in a JSON Web Key Set: every x5c
// entry of each key whose use is not "enc". The S3 store's STS compares the
// certificate of the key that signed a token with the registered
// thumbprints, so these are registered with the lab CA's.
func SigningThumbprints(jwks []byte) ([]string, error) {
	var doc struct {
		Keys []struct {
			Use string   `json:"use"`
			X5C []string `json:"x5c"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwks, &doc); err != nil {
		return nil, fmt.Errorf("realm keys: %w", err)
	}
	var out []string
	for _, k := range doc.Keys {
		if k.Use == "enc" {
			continue
		}
		for _, c := range k.X5C {
			der, err := base64.StdEncoding.DecodeString(c)
			if err != nil {
				return nil, fmt.Errorf("realm keys: certificate: %w", err)
			}
			sum := sha1.Sum(der) //nolint:gosec // the S3 store's thumbprint format
			out = append(out, hex.EncodeToString(sum[:]))
		}
	}
	return out, nil
}
