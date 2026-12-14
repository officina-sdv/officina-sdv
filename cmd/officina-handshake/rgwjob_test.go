// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // the S3 store names certificates by their SHA-1 thumbprint
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/fakes"
)

// signingCert returns the DER bytes of a self-signed certificate, as
// Keycloak publishes one for each realm key in its keys document (x5c).
func signingCert(t *testing.T, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func sha1Hex(der []byte) string {
	sum := sha1.Sum(der) //nolint:gosec // the S3 store's thumbprint format
	return hex.EncodeToString(sum[:])
}

// The S3 store's STS compares the certificate of the realm key that signed
// a token (x5c in the realm's keys document) with the provider's registered
// thumbprints. The rgw job therefore registers the thumbprints of the
// realm's signing certificates, read from
// <identity provider>/realms/officina/protocol/openid-connect/certs, next to
// the lab CA's; an encryption key's certificate is not registered. When the
// keys document cannot be read, the job fails before it registers anything.
func TestRGWJobRegistersTheRealmSigningCertificates(t *testing.T) {
	l := newJobLab(t)
	ca := labCA(t, l)
	block, _ := pem.Decode([]byte(mustRead(t, ca)))
	sig, enc := signingCert(t, "officina"), signingCert(t, "officina-enc")
	keysUp := true
	kc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/realms/officina/protocol/openid-connect/certs" || !keysUp {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{
			{"kid": "k-sig", "kty": "RSA", "alg": "RS256", "use": "sig", "x5c": []string{base64.StdEncoding.EncodeToString(sig)}},
			{"kid": "k-enc", "kty": "RSA", "alg": "RSA-OAEP", "use": "enc", "x5c": []string{base64.StdEncoding.EncodeToString(enc)}},
		}})
	}))
	t.Cleanup(kc.Close)
	f := fakes.NewRGW("AKIDADMIN")
	rgwS := httptest.NewServer(f)
	t.Cleanup(rgwS.Close)
	creds := filepath.Join(l.dir, "rgw-admin")
	l.write("rgw-admin/AccessKey", "AKIDADMIN")
	l.write("rgw-admin/SecretKey", "rgw-admin-secret-canary")
	args := []string{"--openbao-ca=" + ca, "--rgw-credentials=" + creds, "--keycloak-url=" + kc.URL, "--rgw-endpoint=" + rgwS.URL}

	code, out, errOut := l.run("rgw", args...)
	if code != 0 {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errOut)
	}
	p, ok := f.Providers["arn:aws:iam:::oidc-provider/keycloak.lab1.example.org/realms/officina"]
	if !ok {
		t.Fatalf("no provider registered: %v", f.Providers)
	}
	got := make([]string, 0, len(p[2]))
	for _, tp := range p[2] {
		got = append(got, strings.ToLower(tp))
	}
	for _, want := range []string{sha1Hex(block.Bytes), sha1Hex(sig)} {
		if !slices.Contains(got, want) {
			t.Errorf("thumbprints %v lack %s", got, want)
		}
	}
	if slices.Contains(got, sha1Hex(enc)) {
		t.Errorf("thumbprints %v include the encryption key's certificate", got)
	}

	// Unchanged keys: nothing replaced.
	f.Mutations = nil
	if code, out, errOut := l.run("rgw", args...); code != 0 || slices.Contains(f.Mutations, "DeleteOpenIDConnectProvider") {
		t.Errorf("second run: exit %d mutations %v stdout %q stderr %q", code, f.Mutations, out, errOut)
	}

	// Keys document unavailable: the job fails and names it.
	keysUp = false
	f2 := fakes.NewRGW("AKIDADMIN")
	rgw2 := httptest.NewServer(f2)
	t.Cleanup(rgw2.Close)
	code, _, errOut = l.run("rgw", "--openbao-ca="+ca, "--rgw-credentials="+creds, "--keycloak-url="+kc.URL, "--rgw-endpoint="+rgw2.URL)
	if code != 1 || !strings.Contains(errOut, "/realms/officina/protocol/openid-connect/certs") || len(f2.Providers) != 0 {
		t.Errorf("keys unavailable: exit %d stderr %q providers %v", code, errOut, f2.Providers)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a test file
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
