// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package buildinfo

// SetBakedForTest sets the baked values and returns a function that restores them.
func SetBakedForTest(rev, hash string) func() {
	oldRev, oldHash := vcsRevision, binarySHA256
	vcsRevision, binarySHA256 = rev, hash
	return func() { vcsRevision, binarySHA256 = oldRev, oldHash }
}
