// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"crypto/sha1" //nolint:gosec // the thumbprint the object store compares, not a security control
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// TokenClaims are the non-secret claims of a web-identity token that the
// object store matches against a role's trust and the registered provider.
// The token itself, its signature and any other claim are not kept.
type TokenClaims struct {
	Issuer   string   `json:"iss"`
	Subject  string   `json:"sub"`
	Audience []string `json:"aud"`
	// AuthorizedParty and ClientID are the client the token was issued to
	// (claims azp and client_id), when the issuer names it.
	AuthorizedParty string `json:"azp,omitempty"`
	ClientID        string `json:"client_id,omitempty"`
	IssuedAt        int64  `json:"iat"`
	NotBefore       int64  `json:"nbf"`
	Expiry          int64  `json:"exp"`
	LifetimeSeconds int64  `json:"lifetimeSeconds"`
	KeyID           string `json:"kid"`
	Algorithm       string `json:"alg"`
	// KeyPublished reports whether the issuer's key set holds KeyID.
	KeyPublished bool `json:"keyPublished"`
}

func segment(s string, out any) error {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// TokenClaimsOf decodes the header and claims of a token without verifying
// it.
func TokenClaimsOf(token string) (*TokenClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JSON web token")
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	var c struct {
		Iss string          `json:"iss"`
		Sub string          `json:"sub"`
		Aud json.RawMessage `json:"aud"`
		Iat int64           `json:"iat"`
		Nbf int64           `json:"nbf"`
		Exp int64           `json:"exp"`
		Azp string          `json:"azp"`
		Cid string          `json:"client_id"`
	}
	if err := segment(parts[0], &h); err != nil {
		return nil, fmt.Errorf("token header: %w", err)
	}
	if err := segment(parts[1], &c); err != nil {
		return nil, fmt.Errorf("token claims: %w", err)
	}
	out := &TokenClaims{Issuer: c.Iss, Subject: c.Sub, IssuedAt: c.Iat, NotBefore: c.Nbf, Expiry: c.Exp, KeyID: h.Kid, Algorithm: h.Alg,
		AuthorizedParty: c.Azp, ClientID: c.Cid}
	if c.Exp > 0 && c.Iat > 0 {
		out.LifetimeSeconds = c.Exp - c.Iat
	}
	var one string
	if err := json.Unmarshal(c.Aud, &one); err == nil {
		out.Audience = []string{one}
	} else {
		_ = json.Unmarshal(c.Aud, &out.Audience)
	}
	return out, nil
}

// JWK is the form of one published signing key: a certificate chain (x5c)
// and/or modulus and exponent.
type JWK struct {
	KeyID           string `json:"kid"`
	KeyType         string `json:"kty"`
	Algorithm       string `json:"alg,omitempty"`
	Use             string `json:"use,omitempty"`
	X5C             bool   `json:"x5c"`
	ModulusExponent bool   `json:"modulusExponent"`
}

// IssuerInfo summarises the service-account issuer as the object store's
// STS fetches it: the discovery document's issuer and key set URL, the
// published keys, and the SHA-1 thumbprints of the cluster CA that the
// storage job registers with the provider. Error says why a part is missing.
type IssuerInfo struct {
	Issuer        string   `json:"issuer"`
	JWKSURI       string   `json:"jwksUri"`
	Keys          []JWK    `json:"keys"`
	CAThumbprints []string `json:"caThumbprints"`
	Error         string   `json:"error,omitempty"`
}

// Publishes reports whether the key set holds the key ID.
func (i IssuerInfo) Publishes(kid string) bool {
	return slices.ContainsFunc(i.Keys, func(k JWK) bool { return k.KeyID == kid })
}

// ParseIssuer summarises the discovery document, the key set and the CA
// bundle (PEM) of the service-account issuer.
func ParseIssuer(discovery, jwks []byte, caPEM string) IssuerInfo {
	var out IssuerInfo
	var errs []string
	var d struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(discovery, &d); err != nil {
		errs = append(errs, "discovery document: "+err.Error())
	}
	out.Issuer, out.JWKSURI = d.Issuer, d.JWKSURI
	var set struct {
		Keys []struct {
			Kid string   `json:"kid"`
			Kty string   `json:"kty"`
			Alg string   `json:"alg"`
			Use string   `json:"use"`
			N   string   `json:"n"`
			E   string   `json:"e"`
			X5C []string `json:"x5c"`
		} `json:"keys"`
	}
	if jwks != nil {
		if err := json.Unmarshal(jwks, &set); err != nil {
			errs = append(errs, "key set: "+err.Error())
		}
	}
	out.Keys = []JWK{}
	for _, k := range set.Keys {
		out.Keys = append(out.Keys, JWK{KeyID: k.Kid, KeyType: k.Kty, Algorithm: k.Alg, Use: k.Use, X5C: len(k.X5C) > 0, ModulusExponent: k.N != "" && k.E != ""})
	}
	out.CAThumbprints = []string{}
	rest := []byte(caPEM)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			sum := sha1.Sum(b.Bytes) //nolint:gosec // the thumbprint the object store compares
			out.CAThumbprints = append(out.CAThumbprints, hex.EncodeToString(sum[:]))
		}
	}
	out.Error = strings.Join(errs, "; ")
	return out
}
