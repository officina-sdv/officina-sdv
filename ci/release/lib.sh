# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Shared functions of the maintainer release scripts. Sourced, never run.
#
# The release scripts run only on the project's test lab, by a maintainer with
# a verified identity, never in public CI. Settings (environment):
#   OFFICINA_VERSION          release version, for example 0.1.0 (required)
#   OFFICINA_REGISTRY         image repository prefix (default ghcr.io/officina-sdv)
#   OFFICINA_RELEASE_KEY      signing key reference (default openbao://officina-release-signing);
#                             a key management reference, never a key file
#   OFFICINA_IDENTITY_CMD     prints the verified identity as JSON
#                             (default: officina-bootloader login --output json)
#   OFFICINA_BUILDX           image builder (default: docker buildx)
#   OFFICINA_TRIVY            SBOM generator (default: trivy on PATH); its version
#                             must be the one of the lock entry trivy
#   OFFICINA_RELEASE_DIR      hand-over between the scripts (default: .git/officina-release)
#
# Signatures and attestations are made with cosign 3, the release key and the
# offline signing configuration below (no certificate authority, transparency
# log or timestamp authority), as the deployer's own signer does. The release
# key's public key is committed at the repository root as officina-release.pub;
# the signing steps refuse to run when it is missing or belongs to another key.
#   LOCK_RESOLVE              lock tool (default: go run ./conformance/lockcheck/cmd/lock-resolve)

set -euo pipefail

die() {
  echo "$(basename "$0"): $*" >&2
  exit 1
}

# preflight refuses public CI, an unverified or non-maintainer identity and a
# signing key given as a file, then moves to the repository root.
preflight() {
  if [ "${CI:-}" = "true" ]; then
    die "refused with CI=true: release tooling runs only on the project's test lab"
  fi
  REPO_ROOT="$(git rev-parse --show-toplevel)" || die "not inside a Git repository"
  cd "$REPO_ROOT"

  local identity_cmd identity
  identity_cmd="${OFFICINA_IDENTITY_CMD:-officina-bootloader login --output json}"
  # shellcheck disable=SC2086 # the command is a word list by design
  if ! identity="$($identity_cmd 2>/dev/null)"; then
    die "no verified maintainer identity: '$identity_cmd' failed; sign in first"
  fi
  if ! printf '%s' "$identity" | jq -e '.verified == true and ((.roles // []) | index("officina-admin"))' >/dev/null 2>&1; then
    die "no verified maintainer identity: the release needs a verified officina-admin"
  fi
  MAINTAINER="$(printf '%s' "$identity" | jq -r '.username')"
  echo "release: maintainer $MAINTAINER"

  RELEASE_KEY="${OFFICINA_RELEASE_KEY:-openbao://officina-release-signing}"
  case "$RELEASE_KEY" in
    file://*) die "the signing key must be a key reference (for example openbao://officina-release-signing), not a file" ;;
    *://*) ;;
    *) die "the signing key must be a key reference (for example openbao://officina-release-signing), not a file" ;;
  esac

  VERSION="${OFFICINA_VERSION:-}"
  [ -n "$VERSION" ] || die "OFFICINA_VERSION is required"
  REGISTRY="${OFFICINA_REGISTRY:-ghcr.io/officina-sdv}"
  RELEASE_DIR="${OFFICINA_RELEASE_DIR:-$REPO_ROOT/.git/officina-release}"
  BUILDX="${OFFICINA_BUILDX:-docker buildx}"
  TRIVY="${OFFICINA_TRIVY:-trivy}"
  LOCK_RESOLVE="${LOCK_RESOLVE:-go run ./conformance/lockcheck/cmd/lock-resolve}"
  LOCK="charts/officina-sdv/components.lock.yaml"
  mkdir -p "$RELEASE_DIR"
  SIGNING_CONFIG="$RELEASE_DIR/cosign-signing-config.json"
  cat >"$SIGNING_CONFIG" <<'EOF'
{
  "mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
  "caUrls": [],
  "oidcUrls": [],
  "rekorTlogUrls": [],
  "tsaUrls": [],
  "rekorTlogConfig": {"selector": "ANY"},
  "tsaConfig": {"selector": "ANY"}
}
EOF
}

# require_locked_trivy refuses an SBOM generator that is not the Trivy version
# of the lock.
require_locked_trivy() {
  local want got
  want="$(lock_resolve get trivy version)" || die "the lock has no trivy entry"
  got="$("$TRIVY" --version 2>/dev/null | awk '/^Version:/ { print $2; exit }')" ||
    die "trivy ($TRIVY) not found; install it with lock-tool --install trivy"
  [ "${got#v}" = "${want#v}" ] || die "trivy $got is not the locked trivy $want; install it with lock-tool --install trivy"
}

# RELEASE_PUBLIC_KEY is the release public key, committed at the repository
# root and attached to every release: users verify the release signatures
# with it.
RELEASE_PUBLIC_KEY=officina-release.pub

# require_release_public_key refuses to sign unless the committed release
# public key is the public key of the signing key.
require_release_public_key() {
  [ -f "$RELEASE_PUBLIC_KEY" ] ||
    die "$RELEASE_PUBLIC_KEY is not committed at the repository root; commit the release public key first"
  local signing
  signing="$(cosign public-key --key "$RELEASE_KEY" 2>/dev/null)" ||
    die "cannot read the public key of $RELEASE_KEY"
  [ "$(printf '%s\n' "$signing" | tr -d '[:space:]')" = "$(tr -d '[:space:]' <"$RELEASE_PUBLIC_KEY")" ] ||
    die "$RELEASE_PUBLIC_KEY is not the public key of $RELEASE_KEY"
}

require_clean_tree() {
  [ -z "$(git status --porcelain)" ] || die "the working tree has uncommitted changes; release only from a clean commit"
}

# build_and_push <image> <containerfile> [extra build flags...]: builds the
# image reproducibly from the current commit, pushes it and prints its digest.
build_and_push() {
  local image="$1" containerfile="$2"
  shift 2
  [ -f "$containerfile" ] || die "missing Containerfile $containerfile for $image"
  local rev epoch meta digest
  rev="$(git rev-parse HEAD)"
  epoch="$(git log -1 --format=%ct)"
  meta="$(mktemp)"
  # shellcheck disable=SC2086 # BUILDX is a word list by design
  SOURCE_DATE_EPOCH="$epoch" $BUILDX build \
    --file "$containerfile" \
    --platform linux/amd64 \
    --provenance=false --sbom=false \
    --build-arg "SOURCE_DATE_EPOCH=$epoch" \
    --build-arg "VCS_REVISION=$rev" \
    --label "org.opencontainers.image.revision=$rev" \
    --label "org.opencontainers.image.version=$VERSION" \
    "$@" \
    --output "type=image,name=$REGISTRY/$image:sha-${rev:0:12},push=true,rewrite-timestamp=true" \
    --metadata-file "$meta" \
    . >&2 || die "build of $image failed"
  digest="$(jq -r '."containerimage.digest" // empty' "$meta")"
  rm -f "$meta"
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "the builder reported no digest for $image"
  printf '%s\n' "$digest"
}

# sign_and_attest <image> <digest>: signs the image with the release key and
# attaches its SBOM and a provenance statement.
sign_and_attest() {
  local image="$1" digest="$2" ref sbom prov
  ref="$REGISTRY/$image@$digest"
  sbom="$RELEASE_DIR/$image.spdx.json"
  prov="$RELEASE_DIR/$image.provenance.json"
  cosign sign --yes --key "$RELEASE_KEY" --signing-config "$SIGNING_CONFIG" --recursive "$ref" >&2
  "$TRIVY" image --quiet --format spdx-json --output "$sbom" "$ref" >&2
  jq -n --arg ref "$ref" --arg rev "$(git rev-parse HEAD)" --arg by "$MAINTAINER" --arg version "$VERSION" '{
      buildDefinition: {
        buildType: "https://github.com/officina-sdv/officina-sdv/release",
        externalParameters: {source: "https://github.com/officina-sdv/officina-sdv", revision: $rev, version: $version},
        internalParameters: {maintainer: $by}
      },
      runDetails: {builder: {id: "officina-sdv-test-lab-release"}},
      subject: $ref
    }' >"$prov"
  cosign attest --yes --key "$RELEASE_KEY" --signing-config "$SIGNING_CONFIG" --type spdxjson --predicate "$sbom" "$ref" >&2
  cosign attest --yes --key "$RELEASE_KEY" --signing-config "$SIGNING_CONFIG" --type slsaprovenance1 --predicate "$prov" "$ref" >&2
}

# verified_sbom <image> <digest> <out>: checks the release signature and
# writes the verified SBOM attestation to <out>.
verified_sbom() {
  local ref="$REGISTRY/$1@$2"
  cosign verify --key "$RELEASE_KEY" --insecure-ignore-tlog=true "$ref" >/dev/null ||
    die "$ref has no valid release signature"
  cosign verify-attestation --key "$RELEASE_KEY" --insecure-ignore-tlog=true --type spdxjson "$ref" >"$3" ||
    die "$ref has no valid SBOM attestation"
}

# read_release_file <file>: loads key=value lines into the associative array REL.
read_release_file() {
  local file="$RELEASE_DIR/$1" k v
  [ -f "$file" ] || die "$file not found; run the release step first"
  declare -gA REL=()
  while IFS='=' read -r k v; do
    [ -n "$k" ] && REL["$k"]="$v"
  done <"$file"
}

lock_resolve() {
  # shellcheck disable=SC2086 # LOCK_RESOLVE is a word list by design
  $LOCK_RESOLVE "$@"
}
