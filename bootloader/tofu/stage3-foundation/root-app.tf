# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# The AppProject and exactly one root Application officina-sdv at
# git.revision, with the platform signing public key and conformance.enabled
# as Helm values.

locals {
  platform_namespaces = [
    "argocd", "kyverno", "officina-handshake", "officina-workflows", "officina-smoke",
    "cnpg-system", "rook-ceph-operator", "rook-ceph", "keycloak", "kueue-system",
    "argo-events", "argo-workflows", "officina-audit-collector", "officina-system",
    "external-secrets", "harbor", "openbao", "cert-manager", "officina-conformance",
    "default", "kube-public", "kube-node-lease",
  ]
}

resource "helm_release" "root_app" {
  count     = var.install_gitops ? 1 : 0
  name      = "officina-root-app"
  namespace = module.argocd_namespace.name
  chart     = "${path.module}/charts/root-app"
  replace   = true # a rerun installs over a release whose install failed

  values = [yamlencode({
    git          = { url = var.git_url, revision = var.git_revision }
    destinations = local.platform_namespaces
    rootValues = {
      # cephDevices: an existing cluster's loop devices, one OSD each; empty on servers.
      lab           = { dnsZone = var.dns_zone, serverAddresses = var.server_addresses, caCertificate = var.lab_ca_certificate, cephDevices = var.ceph_devices }
      ingress       = { address = var.ingress_address }
      git           = { url = var.git_url, revision = var.git_revision }
      platform      = { signingPublicKey = var.signing_public_key, mirror = "harbor.${var.dns_zone}/officina-mirror" }
      readiness     = var.ceph_readiness
      conformance   = { enabled = var.conformance_enabled }
      components    = yamldecode(lookup(var.component_values, "officina-sdv", "{}"))
      audit         = { collectorClusterIP = var.collector_cluster_ip }
      evidence      = { retentionDays = var.evidence_retention_days }
      secrets       = { maxAgeDays = var.secrets_max_age_days }
      administrator = var.administrator
      handshake     = { image = { digest = var.handshake_image_digest, path = var.handshake_image_path } }
    }
  })]

  depends_on = [helm_release.argocd, helm_release.sweeper, helm_release.external_secrets]
}
