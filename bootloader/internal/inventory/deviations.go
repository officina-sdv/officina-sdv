// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"context"
	"fmt"
	"strings"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
)

// Deviation reasons.
const (
	ReasonNotByDigest    = "not-by-digest"
	ReasonNotInLock      = "not-in-lock"
	ReasonDigestMismatch = "digest-mismatch"
	ReasonUnsigned       = "unsigned"
)

// Deviation is a running image that does not match the lock.
type Deviation struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	Container string `json:"container"`
	Image     string `json:"image"`
	Reason    string `json:"reason"`
}

// splitRef splits an image reference into its repository and digest.
func splitRef(ref string) (repo, digest string) {
	if i := strings.Index(ref, "@"); i >= 0 {
		return ref[:i], ref[i+1:]
	}
	repo = ref
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo = repo[:i]
	}
	return repo, ""
}

// untagged returns a repository without its tag ("repo:tag" → "repo").
func untagged(repo string) string {
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		return repo[:i]
	}
	return repo
}

// deviations compares every running container with the lock: an image not
// referenced by digest, a digest the lock does not record (digest-mismatch
// when its repository is a locked one), and a locked image without a
// platform signature (except bootstrap exceptions: a lock entry flagged as
// one, or an image the exception list allows unsigned in its namespace).
func deviations(ctx context.Context, in Input, running []Running) ([]Deviation, error) {
	byDigest := map[string]lock.Component{}
	lockedRepos := map[string]bool{}
	for _, c := range in.Lock.Images() {
		if c.Digest == "" {
			continue
		}
		byDigest[c.Digest] = c
		if ref, err := c.MirrorRef(in.DNSZone); err == nil {
			repo, _ := splitRef(ref)
			lockedRepos[repo] = true
		}
		lockedRepos[strings.TrimPrefix(c.Source, "oci://")] = true
	}
	signed := map[string]bool{}
	out := []Deviation{}
	for _, r := range running {
		dev := func(reason string) {
			out = append(out, Deviation{Namespace: r.Namespace, Pod: r.Pod, Container: r.Container, Image: r.Image, Reason: reason})
		}
		repo, digest := splitRef(r.Image)
		if digest == "" {
			dev(ReasonNotByDigest)
			continue
		}
		c, ok := byDigest[digest]
		if !ok {
			if lockedRepos[repo] {
				dev(ReasonDigestMismatch)
			} else {
				dev(ReasonNotInLock)
			}
			continue
		}
		if c.BootstrapException || in.Exceptions.AllowsUnsigned(r.Namespace, untagged(repo), digest) {
			continue
		}
		s, seen := signed[r.Image]
		if !seen {
			var err error
			if s, err = in.Signatures.Signed(ctx, r.Image); err != nil {
				return nil, fmt.Errorf("signature of %s: %w", r.Image, err)
			}
			signed[r.Image] = s
		}
		if !s {
			dev(ReasonUnsigned)
		}
	}
	return out, nil
}
