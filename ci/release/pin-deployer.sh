#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Step 4 of a release (`make pin-deployer`): records the officina-bootloader
# image released by `make release-deployer` in the component lock (digest, the
# commit it was built from, base image, distribution snapshot and the SBOM
# attached to the release), writes its digest into the release notes and
# commits both. A digest without a valid release signature is refused.
#   OFFICINA_DEPLOYER_BASE_IMAGE     lock entry of the base image (default debian-13-slim)
#   OFFICINA_DISTRIBUTION_SNAPSHOT   pinned main archive snapshot URL (default: the
#                                    DISTRIBUTION_SNAPSHOT default of bootloader/Containerfile)
#   OFFICINA_SECURITY_SNAPSHOT       pinned security archive snapshot URL (default: the
#                                    DISTRIBUTION_SECURITY_SNAPSHOT default of bootloader/Containerfile)
# The snapshots are required when bootloader/distribution-packages.txt exists.

# shellcheck source=ci/release/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
preflight
require_clean_tree
read_release_file deployer.env

image=officina-bootloader
digest="${REL[$image]:-}"
built_from="${REL[built-from]:-}"
[ -n "$digest" ] && [ -n "$built_from" ] || die "deployer.env names no digest or built-from commit"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
verified_sbom "$image" "$digest" "$work/$image.att"

# containerfile_arg <name> prints the default of a global ARG of the
# Containerfile the deployer was built from.
containerfile_arg() {
  git show "$built_from:bootloader/Containerfile" | awk -F= -v name="$1" '$1 == "ARG " name { print $2; exit }'
}

snapshot_flags=()
packages=bootloader/distribution-packages.txt
if [ -f "$packages" ]; then
  main_snapshot="${OFFICINA_DISTRIBUTION_SNAPSHOT:-$(containerfile_arg DISTRIBUTION_SNAPSHOT)}"
  security_snapshot="${OFFICINA_SECURITY_SNAPSHOT:-$(containerfile_arg DISTRIBUTION_SECURITY_SNAPSHOT)}"
  [ -n "$main_snapshot" ] || die "no distribution snapshot: $packages exists but bootloader/Containerfile names none"
  snapshot_flags=(--distribution-snapshot "$main_snapshot" --package-list "$packages")
  if [ -n "$security_snapshot" ]; then
    snapshot_flags+=(--security-snapshot "$security_snapshot")
  fi
fi

lock_resolve pin --image "$image" --digest "$digest" --built-from "$built_from" \
  --base-image "${OFFICINA_DEPLOYER_BASE_IMAGE:-debian-13-slim}" --sbom-attestation "$work/$image.att" \
  --version "$VERSION" --source "$REGISTRY/$image" --licence Apache-2.0 --stage deployer \
  "${snapshot_flags[@]}" ||
  { git checkout -q -- . && git clean -qfd -- charts/officina-sdv/sbom; die "pinning $image failed"; }

# The release notes page is named after the release tag, v<version>.
notes="docs/release-notes/v$VERSION.md"
line="Deployer image: \`$REGISTRY/$image@$digest\`"
mkdir -p "$(dirname "$notes")"
if [ ! -f "$notes" ]; then
  cat >"$notes" <<EOF
<!-- SPDX-FileCopyrightText: 2026 The Officina SDV Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Officina SDV v$VERSION

$line
EOF
elif grep -q '^Deployer image:' "$notes"; then
  awk -v line="$line" '/^Deployer image:/ { print line; next } { print }' "$notes" >"$work/notes" && cat "$work/notes" >"$notes"
else
  printf '\n%s\n' "$line" >>"$notes"
fi

git add "$LOCK" "charts/officina-sdv/sbom/$image.spdx.json" "$notes"
git commit -q -s -m "Pin deployer image built from ${built_from:0:12}" -m "$image $digest"
echo "pin-deployer: committed $(git rev-parse HEAD)"
