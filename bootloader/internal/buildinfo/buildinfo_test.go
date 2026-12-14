// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package buildinfo_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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

const revision = "0123456789abcdef0123456789abcdef01234567"

func selfHash(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// pushImage starts an in-process registry and pushes an image with the given
// labels. It returns the repository and the image digest.
func pushImage(t *testing.T, labels map[string]string) (string, string) {
	t.Helper()
	srv := httptest.NewServer(registry.New())
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	img, err := mutate.Config(empty.Image, v1.Config{Labels: labels})
	if err != nil {
		t.Fatal(err)
	}
	repo := host + "/officina-sdv/officina-bootloader"
	ref, err := name.ParseReference(repo + ":skeleton")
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
	return repo, d.String()
}

func labels(rev, hash string) map[string]string {
	return map[string]string{
		buildinfo.LabelRevision:     rev,
		buildinfo.LabelBinarySHA256: hash,
	}
}

func options(ref string, baked buildinfo.Values) buildinfo.Options {
	return buildinfo.Options{
		ImageRef: ref,
		Baked:    baked,
	}
}

func wantCause(t *testing.T, err error, cause buildinfo.Cause) {
	t.Helper()
	if err == nil {
		t.Fatalf("verification passed, want cause %s", cause)
	}
	var be *buildinfo.Error
	if !errors.As(err, &be) {
		t.Fatalf("error %v is not a verification error", err)
	}
	if be.Cause != cause {
		t.Fatalf("cause: got %s (%v), want %s", be.Cause, err, cause)
	}
	if be.ExitCode() != 8 {
		t.Fatalf("exit code: got %d, want 8", be.ExitCode())
	}
	if !strings.Contains(err.Error(), string(cause)) {
		t.Fatalf("message %q does not name the cause %s", err.Error(), cause)
	}
}

func TestBakedValuesAreReadFromTheBuild(t *testing.T) {
	restore := buildinfo.SetBakedForTest(revision, strings.Repeat("a", 64))
	defer restore()
	got := buildinfo.Baked()
	if got.VCSRevision != revision || got.BinarySHA256 != strings.Repeat("a", 64) {
		t.Fatalf("baked values: got %+v", got)
	}
}

func TestVerifySucceeds(t *testing.T) {
	h := selfHash(t)
	repo, digest := pushImage(t, labels(revision, h))
	ref := repo + "@" + digest
	id, err := buildinfo.Verify(context.Background(), options(ref, buildinfo.Values{VCSRevision: revision, BinarySHA256: h}))
	if err != nil {
		t.Fatalf("verification failed: %v", err)
	}
	if id.Image() != ref || id.Digest() != digest {
		t.Fatalf("identity: got %s %s, want %s %s", id.Image(), id.Digest(), ref, digest)
	}
	if id.IsZero() {
		t.Fatal("verified identity is zero")
	}
}

func TestMissingReference(t *testing.T) {
	_, err := buildinfo.Verify(context.Background(), options("", buildinfo.Values{VCSRevision: revision, BinarySHA256: selfHash(t)}))
	wantCause(t, err, buildinfo.CauseMissingReference)
}

func TestReferenceByTag(t *testing.T) {
	h := selfHash(t)
	repo, _ := pushImage(t, labels(revision, h))
	_, err := buildinfo.Verify(context.Background(), options(repo+":skeleton", buildinfo.Values{VCSRevision: revision, BinarySHA256: h}))
	wantCause(t, err, buildinfo.CauseNotByDigest)
}

func TestUnknownDigest(t *testing.T) {
	h := selfHash(t)
	repo, _ := pushImage(t, labels(revision, h))
	unknown := "sha256:" + strings.Repeat("0", 64)
	_, err := buildinfo.Verify(context.Background(), options(repo+"@"+unknown, buildinfo.Values{VCSRevision: revision, BinarySHA256: h}))
	wantCause(t, err, buildinfo.CauseLookup)
}

func TestRevisionLabelMismatch(t *testing.T) {
	h := selfHash(t)
	repo, digest := pushImage(t, labels(strings.Repeat("f", 40), h))
	_, err := buildinfo.Verify(context.Background(), options(repo+"@"+digest, buildinfo.Values{VCSRevision: revision, BinarySHA256: h}))
	wantCause(t, err, buildinfo.CauseLabelMismatch)
}

func TestBinaryLabelMismatch(t *testing.T) {
	h := selfHash(t)
	repo, digest := pushImage(t, labels(revision, strings.Repeat("b", 64)))
	_, err := buildinfo.Verify(context.Background(), options(repo+"@"+digest, buildinfo.Values{VCSRevision: revision, BinarySHA256: h}))
	wantCause(t, err, buildinfo.CauseLabelMismatch)
}

func TestMissingLabel(t *testing.T) {
	h := selfHash(t)
	repo, digest := pushImage(t, map[string]string{buildinfo.LabelRevision: revision})
	_, err := buildinfo.Verify(context.Background(), options(repo+"@"+digest, buildinfo.Values{VCSRevision: revision, BinarySHA256: h}))
	wantCause(t, err, buildinfo.CauseLabelMismatch)
}

func TestBinaryHashMismatch(t *testing.T) {
	// The image and the baked values agree, but the running binary is another one.
	other := strings.Repeat("c", 64)
	repo, digest := pushImage(t, labels(revision, other))
	_, err := buildinfo.Verify(context.Background(), options(repo+"@"+digest, buildinfo.Values{VCSRevision: revision, BinarySHA256: other}))
	wantCause(t, err, buildinfo.CauseBinaryMismatch)
}

func TestNotBaked(t *testing.T) {
	repo, digest := pushImage(t, labels(revision, selfHash(t)))
	_, err := buildinfo.Verify(context.Background(), options(repo+"@"+digest, buildinfo.Values{}))
	wantCause(t, err, buildinfo.CauseNotBaked)
}

func TestUnreadableBinary(t *testing.T) {
	h := selfHash(t)
	repo, digest := pushImage(t, labels(revision, h))
	opts := options(repo+"@"+digest, buildinfo.Values{VCSRevision: revision, BinarySHA256: h})
	opts.ReadSelf = func() ([]byte, error) { return nil, errors.New("no such file") }
	_, err := buildinfo.Verify(context.Background(), opts)
	wantCause(t, err, buildinfo.CauseBinaryMismatch)
}

func TestInvalidReference(t *testing.T) {
	_, err := buildinfo.Verify(context.Background(), options("Not A Reference@@", buildinfo.Values{VCSRevision: revision, BinarySHA256: selfHash(t)}))
	wantCause(t, err, buildinfo.CauseNotByDigest)
}

func TestDefaultOptionsReadTheEnvironment(t *testing.T) {
	t.Setenv(buildinfo.EnvImage, "registry.example.org/officina-bootloader@sha256:"+strings.Repeat("1", 64))
	restore := buildinfo.SetBakedForTest(revision, strings.Repeat("a", 64))
	defer restore()
	o := buildinfo.DefaultOptions()
	if o.ImageRef != os.Getenv(buildinfo.EnvImage) || o.Baked.VCSRevision != revision {
		t.Fatalf("default options: %+v", o)
	}
	data, err := o.ReadSelf()
	if err != nil || len(data) == 0 {
		t.Fatalf("reading the running binary: %v", err)
	}
}

func TestNormalizedHashIgnoresTheBakedValue(t *testing.T) {
	zeros := strings.Repeat("0", 64)
	baked := strings.Repeat("e", 64)
	a := []byte("prefix " + zeros + " suffix")
	b := []byte("prefix " + baked + " suffix")
	if buildinfo.NormalizedSHA256(a, "") != buildinfo.NormalizedSHA256(b, baked) {
		t.Fatal("normalised hashes differ")
	}
	sum := sha256.Sum256(a)
	if buildinfo.NormalizedSHA256(a, "") != hex.EncodeToString(sum[:]) {
		t.Fatal("hash without a baked value is not the plain SHA-256")
	}
}

// TestBakingKeepsTheNormalizedHash builds a probe binary twice, once with the
// all-zero placeholder and once with the resulting hash baked in, as the
// image build does, and checks that verification of the second build holds.
func TestBakingKeepsTheNormalizedHash(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a probe binary")
	}
	dir := t.TempDir()
	pkgVar := "github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo.binarySHA256"
	build := func(out, hash string) []byte {
		cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false",
			"-ldflags=-buildid= -X "+pkgVar+"="+hash, "-o", out, "./testdata/bakeprobe")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build: %v\n%s", err, b)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	first := build(filepath.Join(dir, "first"), strings.Repeat("0", 64))
	sum := sha256.Sum256(first)
	h := hex.EncodeToString(sum[:])
	second := build(filepath.Join(dir, "second"), h)
	if bytes.Equal(first, second) {
		t.Fatal("the baked value did not change the binary")
	}
	if got := buildinfo.NormalizedSHA256(second, h); got != h {
		t.Fatalf("normalised hash of the baked binary: got %s, want %s", got, h)
	}
}

func TestIdentityCannotBeSetOutsideVerification(t *testing.T) {
	typ := reflect.TypeFor[buildinfo.Identity]()
	for f := range typ.Fields() {
		if f.IsExported() {
			t.Fatalf("Identity has exported field %s", f.Name)
		}
	}
	var zero buildinfo.Identity
	if !zero.IsZero() || zero.Image() != "" || zero.Digest() != "" {
		t.Fatal("zero identity is not empty")
	}
}
