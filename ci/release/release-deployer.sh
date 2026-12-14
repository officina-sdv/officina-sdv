#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Step 3 of a release (`make release-deployer`): builds officina-bootloader from
# the pinning commit of `make pin-images`, whose lock already pins both project
# images, pushes it, signs it with the project release key and attaches an
# SBOM and a provenance statement, verifies it with the committed release
# public key officina-release.pub and copies that key to the release
# directory as the release's attachment. The binary's revision and SHA-256 are passed
# as build arguments and image labels, so that the running deployer can verify
# its own image.

# shellcheck source=ci/release/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
preflight
require_clean_tree
require_locked_trivy
require_release_public_key

head="$(git rev-parse HEAD)"
parent="$(git rev-parse -q --verify HEAD~1 || true)"
for image in officina-handshake officina-sweeper; do
  pinned="$(lock_resolve get "$image" builtFrom 2>/dev/null || true)"
  if [ -z "$parent" ] || [ "$pinned" != "$parent" ]; then
    die "HEAD is not the pinning commit of pin-images: the lock must pin $image built from HEAD~1"
  fi
done
[ -f bootloader/Containerfile ] || die "missing Containerfile bootloader/Containerfile for officina-bootloader"

# binary_hash prints the hash the Containerfile's binary-hash stage writes: the
# SHA-256 of the deployer binary built with the all-zero placeholder, inside
# the locked build image, at this commit. The image build refuses any other.
binary_hash() {
  local tmp epoch
  tmp="$(mktemp -d)"
  epoch="$(git log -1 --format=%ct)"
  # shellcheck disable=SC2086 # BUILDX is a word list by design
  SOURCE_DATE_EPOCH="$epoch" $BUILDX build \
    --file bootloader/Containerfile \
    --platform linux/amd64 \
    --target binary-hash \
    --build-arg "SOURCE_DATE_EPOCH=$epoch" \
    --build-arg "VCS_REVISION=$head" \
    --output "type=local,dest=$tmp" \
    . >&2 || { rm -rf "$tmp"; die "the binary-hash stage of bootloader/Containerfile failed"; }
  tr -d '[:space:]' <"$tmp/binary.sha256"
  rm -rf "$tmp"
}
sha="$(binary_hash)"
[[ "$sha" =~ ^[0-9a-f]{64}$ ]] || die "could not compute the deployer binary SHA-256"

digest="$(build_and_push officina-bootloader bootloader/Containerfile \
  --build-arg "BINARY_SHA256=$sha" \
  --label "io.github.officina-sdv.bootloader.binary-sha256=$sha")"
sign_and_attest officina-bootloader "$digest"
# Users verify the deployer exactly as the release notes show, with the
# committed release public key, which is attached to the release.
cosign verify --key "$RELEASE_PUBLIC_KEY" --insecure-ignore-tlog=true "$REGISTRY/officina-bootloader@$digest" >/dev/null ||
  die "$REGISTRY/officina-bootloader@$digest does not verify with $RELEASE_PUBLIC_KEY"
cp "$RELEASE_PUBLIC_KEY" "$RELEASE_DIR/$RELEASE_PUBLIC_KEY"
printf 'built-from=%s\nofficina-bootloader=%s\n' "$head" "$digest" >"$RELEASE_DIR/deployer.env"
echo "release-deployer: $REGISTRY/officina-bootloader@$digest; attach $RELEASE_DIR/$RELEASE_PUBLIC_KEY to the release; next: make pin-deployer"
