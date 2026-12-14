# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# One tofu validate error: a reference to an undeclared variable.
output "address" {
  value = var.undeclared
}
