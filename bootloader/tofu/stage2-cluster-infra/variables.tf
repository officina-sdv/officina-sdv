# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Inputs of stage 2. The deployer writes them from the lab configuration and
# the component lock; none of them is secret.

variable "dns_zone" {
  description = "DNS zone of the lab; the gateway serves *.<zone>."
  type        = string
}

variable "ingress_address" {
  description = "Address the gateway answers on (LB IPAM with L2 announcement)."
  type        = string
}

variable "server_addresses" {
  description = "Addresses of the lab servers."
  type        = list(string)
}

variable "images" {
  description = "Locked images by component name: repository and digest (upstream on the first run, the signed mirror afterwards)."
  type = map(object({
    repository = string
    digest     = string
    tag        = optional(string, "")
  }))
}

variable "chart_archives" {
  description = "Directory of the chart archives verified against the component lock (<chart>/chart.tgz)."
  type        = string
}

variable "postrender_binary" {
  description = "The deployer binary, run by Helm as the post-renderer that adds the inventory labels to the workloads of a release."
  type        = string
}

variable "local_path_manifest" {
  description = "Path of the locked local-path-provisioner release manifest."
  type        = string
}

variable "local_path_manifest_sha256" {
  description = "Locked SHA-256 of the local-path-provisioner release manifest."
  type        = string
}

variable "local_path_helper_image" {
  description = "Image of the local-path helper pods, by digest: the locked upstream image on the first run, its signed mirror reference once stage 3 re-applies stage 2."
  type        = string
  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.local_path_helper_image))
    error_message = "local_path_helper_image must be a reference by digest."
  }
}

variable "ca_secret_name" {
  description = "Secret in cert-manager that holds the lab CA; created by the deployer through the Kubernetes API, never by OpenTofu."
  type        = string
  default     = "officina-lab-ca"
}

variable "conformance_enabled" {
  description = "Test lab (lab configuration conformance.enabled): adds the gateway listener of the certificate renewal scenario for conf-renewal.<zone>."
  type        = bool
  default     = false
}
