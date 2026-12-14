# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Inputs of stage 3. The deployer writes them from the lab configuration and
# the component lock; none of them is secret.

variable "dns_zone" {
  description = "DNS zone of the lab; the tools are served as <tool>.<zone>."
  type        = string
}

variable "server_addresses" {
  description = "Addresses of the lab servers."
  type        = list(string)
}

variable "ceph_devices" {
  description = "On an existing cluster, the loop device of each node's object-store daemon (existingCluster.cephDevices); empty on servers."
  type = list(object({
    node   = string
    device = string
  }))
  default = []
}

variable "images" {
  description = "Locked images by component name: repository and digest. OpenBao and Harbor (bootstrap exceptions) use their upstream references; every other image its signed mirror reference."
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

variable "platform_charts" {
  description = "Directory of the repository's charts in the deployer image (charts/)."
  type        = string
}

variable "postrender_binary" {
  description = "The deployer binary, used as Helm post-renderer to give OpenBao its read-only unseal-key volume."
  type        = string
}

variable "git_url" {
  description = "Git repository of the platform charts; the only source Argo CD may use."
  type        = string
}

variable "git_revision" {
  description = "Git revision the root application tracks."
  type        = string
}

variable "git_host_cidrs" {
  description = "Addresses of the Git host; the only egress destination of Argo CD's repository server outside the cluster."
  type        = list(string)
  default     = []
}

variable "signing_public_key" {
  description = "Public key of the platform signing key (PEM), passed to the root application."
  type        = string
  default     = ""
}

variable "profile" {
  description = "Lab profile of the lab configuration: selects the file values/argocd-clusterrole-profile-<profile>.yaml of the Argo CD controller's profile rules."
  type        = string
}

variable "component_values" {
  description = "The lab profile's component values (YAML) per module release (openbao, harbor, argocd), merged over the module's values file, and per platform chart under the key officina-sdv (passed to the root application as components)."
  type        = map(string)
  default     = {}
}

variable "conformance_enabled" {
  description = "Test lab (lab configuration conformance.enabled): passed to the root application, and adds the conformance-only rules of the Argo CD controller."
  type        = bool
  default     = false
}

variable "collector_cluster_ip" {
  description = "Fixed ClusterIP of Service audit-collector (root chart value audit.collectorClusterIP)."
  type        = string
  default     = "10.43.0.250"
}

variable "ingress_address" {
  description = "Address of the shared gateway (ingress.address); the wave charts allow egress to it."
  type        = string
  default     = ""
}

variable "evidence_retention_days" {
  description = "Default COMPLIANCE retention of the evidence and audit buckets (evidence.retentionDays)."
  type        = number
  default     = 1095
}

variable "secrets_max_age_days" {
  description = "Maximum age of every rotatable managed secret (secrets.maxAgeDays)."
  type        = number
  default     = 30
}

variable "administrator" {
  description = "Contact of the first platform administrator (administrator.email and administrator.name)."
  type        = object({ email = string, name = optional(string, "") })
  default     = { email = "", name = "" }
}

variable "lab_ca_certificate" {
  description = "The lab CA certificate (PEM), which Argo CD trusts for the identity provider's issuer and OpenBao for the audit collector."
  type        = string

  validation {
    condition     = strcontains(var.lab_ca_certificate, "-----BEGIN CERTIFICATE-----")
    error_message = "The lab CA certificate is empty or holds no PEM certificate: the secret store would trust nothing for the audit collector."
  }
}

variable "handshake_image_digest" {
  description = "Digest of the released officina-handshake image, from its lock entry; empty until it is released."
  type        = string
  default     = ""
}

variable "handshake_image_path" {
  description = "Repository path of the officina-handshake image below the mirror project, from the same lock entry as the digest; empty until it is released."
  type        = string
  default     = ""
}

variable "install_gitops" {
  description = "Install External Secrets, Argo CD, officina-sweeper and the root application; false until every locked image is mirrored, scanned and signed."
  type        = bool
  default     = true
}

variable "ceph_readiness" {
  description = "Explicit isolated storage observer configuration and locked image."
  type = object({
    enabled       = bool
    producerImage = string
    config        = string
    metadata      = optional(map(string), {})
  })
  default = { enabled = false, producerImage = "", config = "" }
}
