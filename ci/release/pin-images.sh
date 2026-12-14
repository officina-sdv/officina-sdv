#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Step 2 of a release (`make pin-images`): records the images released by
# `make release-images` in the component lock (digest, the commit they were
# built from, base image and the SBOM attached to the release) and commits the
# result. The officina-bootloader image is then built from that commit.
#   OFFICINA_GO_BASE_IMAGE  lock entry of the base image (default distroless-static)

# shellcheck source=ci/release/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
preflight
require_clean_tree
read_release_file images.env

base="${OFFICINA_GO_BASE_IMAGE:-distroless-static}"
built_from="${REL[built-from]:-}"
[ -n "$built_from" ] || die "images.env names no built-from commit"

declare -A stage=([officina-handshake]=gitops [officina-sweeper]=stage3)
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
for image in officina-handshake officina-sweeper; do
  digest="${REL[$image]:-}"
  [ -n "$digest" ] || die "images.env names no digest for $image"
  verified_sbom "$image" "$digest" "$work/$image.att"
  lock_resolve pin --image "$image" --digest "$digest" --built-from "$built_from" \
    --base-image "$base" --sbom-attestation "$work/$image.att" \
    --version "$VERSION" --source "$REGISTRY/$image" --licence Apache-2.0 --stage "${stage[$image]}" ||
    { git checkout -q -- . && git clean -qfd -- charts/officina-sdv/sbom; die "pinning $image failed"; }
done

git add "$LOCK" charts/officina-sdv/sbom/officina-handshake.spdx.json charts/officina-sdv/sbom/officina-sweeper.spdx.json
git commit -q -s -m "Pin project images built from ${built_from:0:12}" \
  -m "officina-handshake ${REL[officina-handshake]}" -m "officina-sweeper ${REL[officina-sweeper]}"
echo "pin-images: committed $(git rev-parse HEAD); next: make release-deployer"
