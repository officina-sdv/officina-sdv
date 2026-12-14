// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package buildinfotest gives tests a verified deployer identity. It does
// not bypass the check: it pushes a deployer image with the identity labels
// to an in-process registry and runs buildinfo.Verify against it with a fake
// running binary whose hash matches the labels.
package buildinfotest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
)

// Revision is the Git revision of the test deployer image.
const Revision = "0123456789abcdef0123456789abcdef01234567"

// Verified returns a deployer identity verified by buildinfo.Verify.
func Verified(t testing.TB) buildinfo.Identity {
	t.Helper()
	binary := []byte("officina-bootloader test binary")
	sum := sha256.Sum256(binary)
	hash := hex.EncodeToString(sum[:])
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	img, err := mutate.Config(empty.Image, v1.Config{Labels: map[string]string{
		buildinfo.LabelRevision: Revision, buildinfo.LabelBinarySHA256: hash,
	}})
	if err != nil {
		t.Fatal(err)
	}
	repo := host + "/officina-sdv/officina-bootloader"
	ref, err := name.ParseReference(repo + ":test")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	id, err := buildinfo.Verify(context.Background(), buildinfo.Options{
		ImageRef: repo + "@" + d.String(),
		Baked:    buildinfo.Values{VCSRevision: Revision, BinarySHA256: hash},
		ReadSelf: func() ([]byte, error) { return binary, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}
