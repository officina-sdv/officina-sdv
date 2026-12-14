<!-- SPDX-FileCopyrightText: 2026 The Officina SDV Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Running the deployer

Define the command once:

```sh
officina-bootloader() {
  docker run --rm -it \
    -v "$HOME/officina/etc:/etc/officina:ro" \
    -e OFFICINA_DEPLOYER_IMAGE="$OFFICINA_IMAGE" \
    "$OFFICINA_IMAGE" "$@"
}
```

Then list the components of the running lab:

```sh
officina-bootloader versions --output json
```
