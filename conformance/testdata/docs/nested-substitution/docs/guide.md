<!-- SPDX-FileCopyrightText: 2026 The Officina SDV Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Reading evidence as an auditor

```sh
aws sts assume-role-with-web-identity \
  --role-arn arn:aws:iam:::role/auditor-read \
  --role-session-name audit \
  --web-identity-token "$(officina-bootloader login --print-token)" \
  --endpoint-url https://s3.<zone>
```
