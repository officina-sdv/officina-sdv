#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Step 1 of a release (`make release-images`): builds officina-handshake and
# officina-sweeper from the current commit, pushes them, signs them with the
# project release key and attaches an SBOM and a provenance statement. The
# digests go to the release directory for `make pin-images`.

# shellcheck source=ci/release/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
preflight
require_clean_tree
require_locked_trivy
require_release_public_key

images=(officina-handshake officina-sweeper)
for image in "${images[@]}"; do
  [ -f "cmd/$image/Containerfile" ] || die "missing Containerfile cmd/$image/Containerfile for $image"
done

out="$RELEASE_DIR/images.env"
tmp="$(mktemp)"
echo "built-from=$(git rev-parse HEAD)" >"$tmp"
for image in "${images[@]}"; do
  digest="$(build_and_push "$image" "cmd/$image/Containerfile")"
  sign_and_attest "$image" "$digest"
  echo "$image=$digest" >>"$tmp"
  echo "release-images: $REGISTRY/$image@$digest"
done
mv "$tmp" "$out"
echo "release-images: done; next: make pin-images"
