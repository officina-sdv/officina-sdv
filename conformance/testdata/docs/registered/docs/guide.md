<!-- SPDX-FileCopyrightText: 2026 The Officina SDV Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Verifying an export

Check the export against its manifest:

```sh
# Run this in the export directory.
sha256sum -c \
  <export dir>/MANIFEST.sha256
```

Show the certificate authority you configured:

```shell
openssl x509 -in <ca certificate> -noout -subject -enddate
```

This block is not a shell block and is not extracted:

```text
officina-bootloader apply
```
