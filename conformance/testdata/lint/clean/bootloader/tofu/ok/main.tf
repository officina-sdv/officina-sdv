# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0

variable "address" {
  type    = string
  default = "10.0.0.1"
}

output "address" {
  value = var.address
}
