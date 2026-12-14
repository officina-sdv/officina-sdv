# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# officina-sweeper from charts/officina-sweeper in its own namespace, by the
# locked digest of its image in the lab mirror. The image is in the lock once
# it is released; until then the sweeper is not installed.

locals {
  sweeper_enabled = var.install_gitops && contains(keys(var.images), "officina-sweeper")
  sweeper_image   = local.sweeper_enabled ? var.images["officina-sweeper"] : { repository = "", digest = "", tag = "" }
}

module "sweeper_namespace" {
  count            = local.sweeper_enabled ? 1 : 0
  source           = "../modules/namespace"
  name             = "officina-sweeper"
  component        = "officina-sweeper"
  stage            = local.stage
  server_addresses = var.server_addresses
  ingress_rules = [{
    # The kubelet's probes come from the node.
    name       = "allow-health-probes"
    ports      = [{ port = 8080 }]
    from_cidrs = [for a in var.server_addresses : "${a}/32"]
  }]
}

resource "helm_release" "sweeper" {
  count     = local.sweeper_enabled ? 1 : 0
  name      = "officina-sweeper"
  namespace = module.sweeper_namespace[0].name
  chart     = "${var.platform_charts}/officina-sweeper"
  replace   = true # a rerun installs over a release whose install failed
  wait      = true

  values = [yamlencode({
    lab      = { dnsZone = var.dns_zone }
    platform = { mirror = "harbor.${var.dns_zone}/officina-mirror" }
    image = {
      path   = trimprefix(local.sweeper_image.repository, "harbor.${var.dns_zone}/officina-mirror/")
      digest = local.sweeper_image.digest
    }
  })]

  postrender = {
    binary_path = var.postrender_binary
    args        = ["postrender", "inventory:stage3:officina-sweeper"]
  }
}
