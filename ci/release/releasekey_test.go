// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// throwawayPublicKey returns the PEM public key of a key made for one test.
func throwawayPublicKey(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// Both signing steps refuse without the committed release public key, or
// with one that is not the public key of the signing key.
func TestSigningNeedsTheCommittedReleaseKey(t *testing.T) {
	for _, script := range []string{"release-images.sh", "release-deployer.sh"} {
		t.Run(script+" without the key", func(t *testing.T) {
			e := newEnv(t)
			e.git("rm", "-q", "officina-release.pub")
			e.git("commit", "-q", "-s", "-m", "Remove the key")
			code, out := e.run(script)
			if code == 0 || !strings.Contains(out, "officina-release.pub") {
				t.Fatalf("exit %d\n%s", code, out)
			}
			if strings.Contains(e.cosignLog(), "sign ") {
				t.Errorf("signer called without the release public key:\n%s", e.cosignLog())
			}
		})
		t.Run(script+" with another key", func(t *testing.T) {
			e := newEnv(t)
			e.write("officina-release.pub", throwawayPublicKey(t))
			e.git("add", "officina-release.pub")
			e.git("commit", "-q", "-s", "-m", "Another key")
			code, out := e.run(script)
			if code == 0 || !strings.Contains(out, "is not the public key of") {
				t.Fatalf("exit %d\n%s", code, out)
			}
			if strings.Contains(e.cosignLog(), "sign --yes") {
				t.Errorf("signer called with a mismatching release public key:\n%s", e.cosignLog())
			}
		})
	}
}

// The deployer release verifies the image with the committed key exactly as
// the release notes document, and attaches the key to the release.
func TestDeployerReleaseAttachesAndUsesTheKey(t *testing.T) {
	e := newEnv(t)
	if code, out := e.run("release-images.sh"); code != 0 {
		t.Fatalf("release-images: exit %d\n%s", code, out)
	}
	if code, out := e.run("pin-images.sh"); code != 0 {
		t.Fatalf("pin-images: exit %d\n%s", code, out)
	}
	code, out := e.run("release-deployer.sh")
	if code != 0 {
		t.Fatalf("release-deployer: exit %d\n%s", code, out)
	}
	ref := e.vars["OFFICINA_REGISTRY"] + "/officina-bootloader@" + e.releaseFile("deployer.env")["officina-bootloader"]
	if !strings.Contains(e.cosignLog(), "verify --key officina-release.pub --insecure-ignore-tlog=true "+ref) {
		t.Errorf("the released deployer was not verified with the committed key:\n%s", e.cosignLog())
	}
	want, err := os.ReadFile(filepath.Join(e.repo, "officina-release.pub"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(e.vars["OFFICINA_RELEASE_DIR"], "officina-release.pub"))
	if err != nil || string(got) != string(want) {
		t.Errorf("release attachment officina-release.pub = %q, %v", got, err)
	}
	if !strings.Contains(out, "officina-release.pub") {
		t.Errorf("the output does not name the attachment:\n%s", out)
	}
}
