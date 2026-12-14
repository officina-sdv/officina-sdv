# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# The shared gateway: namespace officina-gateway (restricted, default deny;
# the Gateway's data path runs in Cilium Envoy in kube-system, so no pod runs
# here), the address pool and its L2 announcement, the Gateway with the
# wildcard certificate and the 308 redirect, and the api.<zone> certificate.
# On a test lab (conformance_enabled) the Gateway also has the listener
# conf-renewal for the certificate renewal scenario.

module "gateway_namespace" {
  source           = "../modules/namespace"
  name             = "officina-gateway"
  component        = "gateway"
  stage            = local.stage
  server_addresses = var.server_addresses
}

resource "helm_release" "gateway" {
  name      = "officina-gateway"
  namespace = module.gateway_namespace.name
  chart     = "${path.module}/charts/gateway"
  replace   = true # a rerun installs over a release whose install failed

  values = [yamlencode({
    dnsZone               = var.dns_zone
    ingressAddress        = var.ingress_address
    issuer                = "officina-lab-ca"
    gatewayName           = "officina"
    renewBeforePercentage = 33
    conformance           = { enabled = var.conformance_enabled }
  })]

  depends_on = [helm_release.issuer]
}
