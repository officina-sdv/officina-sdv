// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package buildinfo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"runtime/debug"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Values baked into the binary at build time with
//
//	-ldflags "-X <package>.vcsRevision=<commit> -X <package>.binarySHA256=<hash>"
//
// binarySHA256 is the SHA-256 of the binary as built with the all-zero
// placeholder in its place (see NormalizedSHA256), so that a binary can carry
// its own hash.
var (
	vcsRevision  string
	binarySHA256 string
)

const (
	// EnvImage names the deployer image reference, by digest, that the
	// invocation started.
	EnvImage = "OFFICINA_DEPLOYER_IMAGE"
	// LabelRevision is the image label holding the source revision.
	LabelRevision = "org.opencontainers.image.revision"
	// LabelBinarySHA256 is the image label holding the deployer binary hash.
	LabelBinarySHA256 = "io.github.officina-sdv.bootloader.binary-sha256"

	// placeholder is baked in place of the binary hash for the hashing build.
	placeholder = "0000000000000000000000000000000000000000000000000000000000000000"
)

var hexHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Values are the identity values baked into a binary.
type Values struct {
	VCSRevision  string
	BinarySHA256 string
}

// Baked returns the values baked into the running binary. The revision falls
// back to the Go build information when it was not baked.
func Baked() Values {
	v := Values{VCSRevision: vcsRevision, BinarySHA256: binarySHA256}
	if v.VCSRevision == "" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" {
					v.VCSRevision = s.Value
				}
			}
		}
	}
	return v
}

// NormalizedSHA256 returns the SHA-256 of a binary with every occurrence of
// its baked hash replaced by the all-zero placeholder. With no baked hash it
// is the plain SHA-256.
func NormalizedSHA256(binary []byte, baked string) string {
	if hexHash.MatchString(baked) && baked != placeholder {
		binary = bytes.ReplaceAll(binary, []byte(baked), []byte(placeholder))
	}
	sum := sha256.Sum256(binary)
	return hex.EncodeToString(sum[:])
}

// Cause names why the self-identity check failed.
type Cause string

// Causes of a failed self-identity check.
const (
	CauseMissingReference Cause = "deployer image reference missing"
	CauseNotByDigest      Cause = "deployer image reference not by digest"
	CauseLookup           Cause = "deployer image not found in its registry"
	CauseLabelMismatch    Cause = "deployer image labels do not match the binary"
	CauseBinaryMismatch   Cause = "running binary does not match the deployer image"
	CauseNotBaked         Cause = "binary was built without its identity values"
)

// Error is a failed self-identity check. Its exit code is 8.
type Error struct {
	Cause  Cause
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return string(e.Cause)
	}
	return string(e.Cause) + ": " + e.Detail
}

// ExitCode is the deployer exit status for this error.
func (e *Error) ExitCode() int { return 8 }

// Identity is the verified deployer image. Only Verify creates a non-zero one,
// and it is the only source of the deployer image and digest of a run.
type Identity struct {
	image  string
	digest string
}

// Image returns the verified reference, <repository>@sha256:<digest>.
func (i Identity) Image() string { return i.image }

// Digest returns the verified image digest, sha256:<hex>.
func (i Identity) Digest() string { return i.digest }

// IsZero reports whether the identity was not verified.
func (i Identity) IsZero() bool { return i.image == "" }

// Options configure Verify.
type Options struct {
	// ImageRef is the reference the invocation started, by digest.
	ImageRef string
	// Baked are the values baked into the running binary.
	Baked Values
	// ReadSelf returns the running binary; it defaults to os.Executable.
	ReadSelf func() ([]byte, error)
	// Remote are extra registry options, for example a transport.
	Remote []remote.Option
}

// DefaultOptions reads the reference from the environment, the baked values
// from the binary and the binary from os.Executable.
func DefaultOptions() Options {
	return Options{ImageRef: os.Getenv(EnvImage), Baked: Baked(), ReadSelf: readSelf}
}

func readSelf() ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return os.ReadFile(exe) //nolint:gosec // the running binary itself
}

// Verify checks the deployer's own image: the reference is by digest, it
// resolves in its registry, its labels equal the baked values and the running
// binary's hash equals the baked hash.
func Verify(ctx context.Context, o Options) (Identity, error) {
	if o.ImageRef == "" {
		return Identity{}, &Error{Cause: CauseMissingReference, Detail: EnvImage + " is not set"}
	}
	ref, err := name.NewDigest(o.ImageRef)
	if err != nil {
		return Identity{}, &Error{Cause: CauseNotByDigest, Detail: o.ImageRef}
	}
	if o.Baked.VCSRevision == "" || !hexHash.MatchString(o.Baked.BinarySHA256) {
		return Identity{}, &Error{Cause: CauseNotBaked}
	}
	img, err := remote.Image(ref, append([]remote.Option{remote.WithContext(ctx)}, o.Remote...)...)
	if err != nil {
		return Identity{}, &Error{Cause: CauseLookup, Detail: fmt.Sprintf("%s: %v", o.ImageRef, err)}
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return Identity{}, &Error{Cause: CauseLookup, Detail: fmt.Sprintf("%s: reading image config: %v", o.ImageRef, err)}
	}
	labels := cfg.Config.Labels
	if got := labels[LabelRevision]; got != o.Baked.VCSRevision {
		return Identity{}, &Error{Cause: CauseLabelMismatch,
			Detail: fmt.Sprintf("%s is %q, the binary was built from %q", LabelRevision, got, o.Baked.VCSRevision)}
	}
	if got := labels[LabelBinarySHA256]; got != o.Baked.BinarySHA256 {
		return Identity{}, &Error{Cause: CauseLabelMismatch,
			Detail: fmt.Sprintf("%s is %q, the binary carries %q", LabelBinarySHA256, got, o.Baked.BinarySHA256)}
	}
	read := o.ReadSelf
	if read == nil {
		read = readSelf
	}
	self, err := read()
	if err != nil {
		return Identity{}, &Error{Cause: CauseBinaryMismatch, Detail: fmt.Sprintf("reading the running binary: %v", err)}
	}
	if got := NormalizedSHA256(self, o.Baked.BinarySHA256); got != o.Baked.BinarySHA256 {
		return Identity{}, &Error{Cause: CauseBinaryMismatch, Detail: fmt.Sprintf("running binary hash %s, image %s", got, o.Baked.BinarySHA256)}
	}
	return Identity{image: ref.String(), digest: ref.DigestStr()}, nil
}
