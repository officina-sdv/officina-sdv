// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package testimage_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"

	"github.com/officina-sdv/officina-sdv/conformance/testimage"
)

// buildSleeper compiles the static sleeper of the test image.
func buildSleeper(t *testing.T) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "sleeper")
	cmd := exec.Command("go", "build", "-trimpath", "-o", out, "./sleeper")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build the sleeper: %v\n%s", err, b)
	}
	data, err := os.ReadFile(out) //nolint:gosec // built above
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The test image is built from the static sleeper, pushed and signed with
// a throwaway key in cosign's format; the signature verifies with that key
// only, and only for that digest.
func TestBuildPushSignVerify(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	t.Cleanup(srv.Close)
	repo, err := name.NewRepository(strings.TrimPrefix(srv.URL, "http://")+"/officina-conformance/sleeper", name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	img, err := testimage.Build(buildSleeper(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	digest, err := testimage.Push(ctx, repo, img)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(digest.String(), "sha256:") {
		t.Fatalf("digest %s", digest)
	}
	k := key(t)
	if err := testimage.Sign(ctx, repo, digest, k); err != nil {
		t.Fatal(err)
	}
	if err := testimage.Verify(ctx, repo, digest, &k.PublicKey); err != nil {
		t.Errorf("verify with the signing key: %v", err)
	}
	if err := testimage.Verify(ctx, repo, digest, &key(t).PublicKey); err == nil {
		t.Error("verified with another key")
	}
	other, err := testimage.Build([]byte("not the sleeper"))
	if err != nil {
		t.Fatal(err)
	}
	od, err := testimage.Push(ctx, repo, other)
	if err != nil {
		t.Fatal(err)
	}
	if err := testimage.Verify(ctx, repo, od, &k.PublicKey); err == nil {
		t.Error("an unsigned digest verified")
	}
}

// The image runs the sleeper as a non-root user, as Pod Security's
// restricted level requires.
func TestImageConfig(t *testing.T) {
	img, err := testimage.Build([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	cf, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	if len(cf.Config.Entrypoint) != 1 || cf.Config.Entrypoint[0] != testimage.Entrypoint || cf.Config.User != testimage.User ||
		cf.OS != "linux" || cf.Architecture != "amd64" {
		t.Errorf("config %+v", cf.Config)
	}
}
