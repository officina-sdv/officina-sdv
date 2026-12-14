# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# External Secrets v2.14.0 in namespace external-secrets from its signed
# mirror reference. It reads OpenBao with its own Kubernetes auth role.

locals {
  eso_image = var.install_gitops ? var.images["external-secrets-image"] : { repository = "", digest = "", tag = "" }
  eso_image_values = {
    repository = local.eso_image.repository
    tag        = "${local.eso_image.tag}@${local.eso_image.digest}"
  }
}

module "external_secrets_namespace" {
  count            = var.install_gitops ? 1 : 0
  source           = "../modules/namespace"
  name             = "external-secrets"
  component        = "external-secrets"
  stage            = local.stage
  allow_apiserver  = true
  server_addresses = var.server_addresses
  ingress_rules = [{
    # The API server (host network) calls the admission webhook.
    name       = "allow-webhook-from-apiserver"
    pod_labels = { "app.kubernetes.io/name" = "external-secrets-webhook" }
    ports      = [{ port = 10250 }]
    from_cidrs = [for a in var.server_addresses : "${a}/32"]
  }]
  egress_rules = [{
    name          = "allow-openbao"
    ports         = [{ port = 8200 }]
    to_namespaces = ["openbao"]
  }]
}

resource "helm_release" "external_secrets" {
  count     = var.install_gitops ? 1 : 0
  name      = "external-secrets"
  namespace = module.external_secrets_namespace[0].name
  chart     = "${var.chart_archives}/external-secrets/chart.tgz"
  replace   = true # a rerun installs over a release whose install failed
  wait      = true
  timeout   = 600

  values = [yamlencode({
    installCRDs        = true
    image              = local.eso_image_values
    webhook            = { image = local.eso_image_values, securityContext = local.restricted_container, podSecurityContext = local.restricted_pod }
    certController     = { image = local.eso_image_values, securityContext = local.restricted_container, podSecurityContext = local.restricted_pod }
    securityContext    = local.restricted_container
    podSecurityContext = local.restricted_pod
    serviceMonitor     = { enabled = false }
  })]

  postrender = {
    binary_path = var.postrender_binary
    args        = ["postrender", "inventory:stage3:external-secrets"]
  }
}
