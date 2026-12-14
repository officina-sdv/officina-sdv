// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package testimage builds, pushes, signs and verifies the conformance test
// image: one static sleeper that runs as a non-root user. Tests build it
// locally and sign it with a throwaway key in cosign's format (a simple
// signing payload in a .sig image next to the signed digest); on a lab the
// locked test image is signed by the platform key when it is mirrored.
package testimage

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// The test image's process and user.
const (
	Entrypoint = "/sleeper"
	User       = "65532:65532"
)

// cosign's names for a signature.
const (
	payloadType     = "application/vnd.dev.cosign.simplesigning.v1+json"
	signatureKey    = "dev.cosignproject.cosign/signature"
	signatureType   = "cosign container image signature"
	sigTagSeparator = "-"
)

// Build returns the test image with the sleeper binary at /sleeper.
func Build(sleeper []byte) (v1.Image, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{Name: strings.TrimPrefix(Entrypoint, "/"), Mode: 0o755, Size: int64(len(sleeper)), Uid: 65532, Gid: 65532,
		ModTime: time.Unix(0, 0)}
	if err := tw.WriteHeader(hdr); err != nil {
		return nil, err
	}
	if _, err := tw.Write(sleeper); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	data := buf.Bytes()
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil })
	if err != nil {
		return nil, err
	}
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		return nil, err
	}
	cf, err := img.ConfigFile()
	if err != nil {
		return nil, err
	}
	cf = cf.DeepCopy()
	cf.OS, cf.Architecture = "linux", "amd64"
	cf.Config.Entrypoint = []string{Entrypoint}
	cf.Config.User = User
	return mutate.ConfigFile(img, cf)
}

// Push writes the image by digest and returns the digest.
func Push(ctx context.Context, repo name.Repository, img v1.Image) (v1.Hash, error) {
	d, err := img.Digest()
	if err != nil {
		return v1.Hash{}, err
	}
	if err := remote.Write(repo.Digest(d.String()), img, remote.WithContext(ctx)); err != nil {
		return v1.Hash{}, fmt.Errorf("push %s: %w", repo, err)
	}
	return d, nil
}

func sigTag(repo name.Repository, digest v1.Hash) name.Tag {
	return repo.Tag(digest.Algorithm + sigTagSeparator + digest.Hex + ".sig")
}

type payload struct {
	Critical struct {
		Identity struct {
			DockerReference string `json:"docker-reference"`
		} `json:"identity"`
		Image struct {
			DockerManifestDigest string `json:"docker-manifest-digest"`
		} `json:"image"`
		Type string `json:"type"`
	} `json:"critical"`
	Optional map[string]any `json:"optional"`
}

// Sign signs a digest with an ECDSA P-256 key in cosign's format.
func Sign(ctx context.Context, repo name.Repository, digest v1.Hash, key *ecdsa.PrivateKey) error {
	var p payload
	p.Critical.Identity.DockerReference = repo.String()
	p.Critical.Image.DockerManifestDigest = digest.String()
	p.Critical.Type = signatureType
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		return err
	}
	img, err := mutate.Append(empty.Image, mutate.Addendum{
		Layer:       static.NewLayer(body, payloadType),
		Annotations: map[string]string{signatureKey: base64.StdEncoding.EncodeToString(sig)},
	})
	if err != nil {
		return err
	}
	img = mutate.MediaType(img, types.OCIManifestSchema1)
	if err := remote.Write(sigTag(repo, digest), img, remote.WithContext(ctx)); err != nil {
		return fmt.Errorf("push the signature of %s: %w", digest, err)
	}
	return nil
}

// Verify checks the cosign signature of a digest with a public key.
func Verify(ctx context.Context, repo name.Repository, digest v1.Hash, pub *ecdsa.PublicKey) error {
	img, err := remote.Image(sigTag(repo, digest), remote.WithContext(ctx))
	if err != nil {
		return fmt.Errorf("signature of %s: %w", digest, err)
	}
	m, err := img.Manifest()
	if err != nil {
		return err
	}
	layers, err := img.Layers()
	if err != nil {
		return err
	}
	for i, l := range layers {
		if i >= len(m.Layers) {
			break
		}
		b64 := m.Layers[i].Annotations[signatureKey]
		sig, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || b64 == "" {
			continue
		}
		rc, err := l.Uncompressed()
		if err != nil {
			return err
		}
		body, err := io.ReadAll(io.LimitReader(rc, 1<<20))
		_ = rc.Close()
		if err != nil {
			return err
		}
		var p payload
		if json.Unmarshal(body, &p) != nil || p.Critical.Image.DockerManifestDigest != digest.String() {
			continue
		}
		sum := sha256.Sum256(body)
		if ecdsa.VerifyASN1(pub, sum[:], sig) {
			return nil
		}
	}
	return errors.New("no signature of " + digest.String() + " verifies with the key")
}
