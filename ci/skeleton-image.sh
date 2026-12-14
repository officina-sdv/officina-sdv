#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Builds the deployer image from the current commit and pushes it by digest to
# the local OCI registry of the VM test lab. Maintainer tool for test labs.
#
# Environment:
#   REGISTRY        registry host[:port]; default: `registry` of LAB_FILE
#   REGISTRY_HTTP   set to "true" for a registry served over plain HTTP
#                   (default: true for localhost and 127.0.0.1)
#   LAB_FILE        lab file; default conformance/lab/vmlab/lab.example.yaml
#   PUSH            set to "false" to build only (default "true")
#   BUILDER         an existing docker-container builder to use (keeps its
#                   cache between builds); default: a new builder per run
#
# It builds with its own BuildKit builder from the locked BuildKit image
# (host network), because the docker driver cannot push by digest. The image
# is pushed with OCI media types and without attestations, as `make repro`
# builds it, so both report the same digest for the same commit.
set -euo pipefail

if [ "${CI:-}" = "true" ]; then
  echo "skeleton-image: refused with CI=true (test lab only)" >&2
  exit 1
fi

root="$(git rev-parse --show-toplevel)"
lab_file="${LAB_FILE:-$root/conformance/lab/vmlab/lab.example.yaml}"
registry="${REGISTRY:-$(awk -F': *' '$1 == "registry" { print $2; exit }' "$lab_file")}"
if [ -z "$registry" ]; then
  echo "skeleton-image: no registry (set REGISTRY or 'registry' in $lab_file)" >&2
  exit 1
fi

revision="$(git -C "$root" rev-parse HEAD)"
epoch="$(git -C "$root" log -1 --format=%ct)"
image="$registry/officina-sdv/officina-bootloader"
tmp="$(mktemp -d)"
if [ -n "${BUILDER:-}" ]; then
  builder="$BUILDER"
  trap 'rm -rf "$tmp"' EXIT
else
  builder="officina-skeleton-$$"
  trap 'docker buildx rm --force "$builder" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT

  lock_get() { (cd "$root" && go run ./conformance/lockcheck/cmd/lock-resolve get "$1" "$2"); }
  buildkit="$(lock_get buildkit source)@$(lock_get buildkit digest)"
  http="${REGISTRY_HTTP:-}"
  if [ -z "$http" ]; then
    case "$registry" in localhost:* | localhost | 127.0.0.1:* | 127.0.0.1) http=true ;; *) http=false ;; esac
  fi
  config=()
  if [ "$http" = "true" ]; then
    printf '[registry."%s"]\n  http = true\n  insecure = true\n' "$registry" >"$tmp/buildkitd.toml"
    config=(--buildkitd-config "$tmp/buildkitd.toml")
  fi
  docker buildx create --name "$builder" --driver docker-container \
    --driver-opt network=host --driver-opt "image=$buildkit" "${config[@]}" >/dev/null
fi

export SOURCE_DATE_EPOCH="$epoch"
docker buildx build --builder "$builder" -f "$root/bootloader/Containerfile" --target binary-hash \
  --build-arg VCS_REVISION="$revision" --output "type=local,dest=$tmp" "$root"
hash="$(cat "$tmp/binary.sha256")"

if [ "${PUSH:-true}" = "false" ]; then
  docker buildx build --builder "$builder" -f "$root/bootloader/Containerfile" \
    --build-arg VCS_REVISION="$revision" --build-arg BINARY_SHA256="$hash" \
    --tag "$image:skeleton" --load "$root"
  echo "built $image:skeleton (binary $hash); not pushed"
  exit 0
fi

docker buildx build --builder "$builder" -f "$root/bootloader/Containerfile" \
  --provenance=false --sbom=false \
  --build-arg VCS_REVISION="$revision" --build-arg BINARY_SHA256="$hash" \
  --output "type=image,name=$image,push=true,push-by-digest=true,oci-mediatypes=true,rewrite-timestamp=true" \
  --metadata-file "$tmp/metadata.json" "$root"
digest="$(awk -F'"' '/"containerimage.digest"/ { print $4 }' "$tmp/metadata.json")"
echo "$image@$digest"
