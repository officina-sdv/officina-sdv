// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // the thumbprint the object store compares
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// unsignedJWT returns a token with the given header and claims and a dummy
// signature (the check never verifies one).
func unsignedJWT(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(header) + "." + enc(claims) + ".c2lnbmF0dXJlLW5vdC1jaGVja2Vk"
}

// The token's non-secret claims are what the object store matches against
// the role's trust and the registered provider: issuer, subject, audience,
// lifetime, and the key that signed it. Nothing else of the token is kept.
func TestTokenClaimsOfAProjectedToken(t *testing.T) {
	tok := unsignedJWT(t, map[string]any{"alg": "RS256", "kid": "key-1"}, map[string]any{
		"iss": "https://kubernetes.default.svc.cluster.local", "sub": "system:serviceaccount:officina-system:officina-bootloader",
		"aud": []string{"sts.rgw.officina"}, "iat": 1795680000, "nbf": 1795680000, "exp": 1795680600,
		"kubernetes.io": map[string]any{"namespace": "officina-system", "serviceaccount": map[string]any{"uid": "u-1"}},
	})
	c, err := TokenClaimsOf(tok)
	if err != nil {
		t.Fatal(err)
	}
	want := TokenClaims{Issuer: "https://kubernetes.default.svc.cluster.local", Subject: "system:serviceaccount:officina-system:officina-bootloader",
		Audience: []string{"sts.rgw.officina"}, IssuedAt: 1795680000, NotBefore: 1795680000, Expiry: 1795680600, LifetimeSeconds: 600,
		KeyID: "key-1", Algorithm: "RS256"}
	if got, _ := json.Marshal(c); string(got) != string(mustJSON(t, want)) {
		t.Errorf("claims %s, want %s", got, mustJSON(t, want))
	}
	// A single-string audience is a list of one.
	tok = unsignedJWT(t, map[string]any{"alg": "RS256"}, map[string]any{"aud": "sts.rgw.officina"})
	if c, err := TokenClaimsOf(tok); err != nil || len(c.Audience) != 1 || c.Audience[0] != "sts.rgw.officina" {
		t.Errorf("string audience: %+v %v", c, err)
	}
	if _, err := TokenClaimsOf("not-a-token"); err == nil {
		t.Error("a malformed token was decoded")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A refusal of the token service keeps its code, its message and its
// request ID (which find the request in the gateway's log), never the token,
// even when the message echoes it; the request carries exactly the recorded
// parameters.
func TestSTSRefusalKeepsItsMessageWithoutTheToken(t *testing.T) {
	token := unsignedJWT(t, map[string]any{"alg": "RS256"}, map[string]any{"sub": "x"})
	var form map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		form = map[string]string{"RoleArn": r.Form.Get("RoleArn"), "RoleSessionName": r.Form.Get("RoleSessionName"), "DurationSeconds": r.Form.Get("DurationSeconds")}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`<ErrorResponse><Error><Type>Sender</Type><Code>InvalidArgument</Code><Message>token ` + r.Form.Get("WebIdentityToken") +
			` rejected</Message></Error><RequestId>tx00000aaa-0000000001-default</RequestId></ErrorResponse>`))
	}))
	defer srv.Close()
	_, err := AssumeRoleWithWebIdentity(context.Background(), nil, srv.URL, "export-reader", token, time.Hour)
	e, ok := Refused(err)
	if !ok || e.Code != "InvalidArgument" || e.RequestID != "tx00000aaa-0000000001-default" {
		t.Fatalf("refusal %+v (%v)", e, err)
	}
	if strings.Contains(err.Error(), token) || strings.Contains(e.Message, token) || strings.Contains(err.Error(), strings.Split(token, ".")[1]) {
		t.Errorf("the refusal shows the token: %v", err)
	}
	if !strings.Contains(e.Message, "rejected") || !strings.Contains(err.Error(), "rejected") || !strings.Contains(err.Error(), "tx00000aaa") {
		t.Errorf("refusal %q lacks the message or the request ID", err)
	}
	want := NewSTSRequest("export-reader", time.Hour)
	if form["RoleArn"] != want.RoleARN || form["RoleSessionName"] != want.RoleSessionName || form["DurationSeconds"] != "3600" || want.DurationSeconds != 3600 {
		t.Errorf("sent %v, recorded %+v", form, want)
	}
}

// The issuer's discovery document and key set as the object store fetches
// them: which keys are published and in which form (a certificate chain, or
// modulus and exponent only), and the thumbprints of the CA the storage job
// registers with the provider.
func TestIssuerSummary(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kubernetes"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha1.Sum(der) //nolint:gosec // the thumbprint the object store compares
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	discovery := []byte(`{"issuer":"https://kubernetes.default.svc.cluster.local","jwks_uri":"https://172.20.0.3:6443/openid/v1/jwks","id_token_signing_alg_values_supported":["RS256"]}`)
	jwks := []byte(`{"keys":[{"use":"sig","kty":"RSA","kid":"key-1","alg":"RS256","n":"AQAB","e":"AQAB"},{"kty":"RSA","kid":"key-2","x5c":["MIIB"]}]}`)
	got := ParseIssuer(discovery, jwks, caPEM)
	if got.Issuer != "https://kubernetes.default.svc.cluster.local" || got.JWKSURI != "https://172.20.0.3:6443/openid/v1/jwks" || got.Error != "" {
		t.Errorf("issuer %+v", got)
	}
	if len(got.Keys) != 2 || got.Keys[0] != (JWK{KeyID: "key-1", KeyType: "RSA", Algorithm: "RS256", Use: "sig", ModulusExponent: true}) ||
		got.Keys[1] != (JWK{KeyID: "key-2", KeyType: "RSA", X5C: true}) {
		t.Errorf("keys %+v", got.Keys)
	}
	if len(got.CAThumbprints) != 1 || got.CAThumbprints[0] != hex.EncodeToString(sum[:]) {
		t.Errorf("thumbprints %v, want %x", got.CAThumbprints, sum)
	}
	if !got.Publishes("key-1") || got.Publishes("key-3") {
		t.Error("published key lookup")
	}
	if bad := ParseIssuer([]byte("<html>"), nil, ""); bad.Error == "" {
		t.Error("an unreadable discovery document gave no error")
	}
}
