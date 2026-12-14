# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Harbor v2.15.4 (chart 1.19.4) in namespace harbor, registry storage on a
# local-path volume, served as harbor.<zone> through the shared gateway; the
# local sign-in is refused at the gateway from outside the cluster. Every
# component serves TLS with a lab-CA certificate: in-cluster clients reach
# core at its Service under the same name (the cluster resolver answers it),
# and the gateway re-encrypts to core and portal.
#
# The release is named officina-harbor so that the Secrets the chart renders
# never collide with the internal Secrets the deployer creates beforehand.

locals {
  harbor_images = {
    portal      = "harbor-portal"
    core        = "harbor-core"
    jobservice  = "harbor-jobservice"
    registry    = "harbor-registry"
    registryctl = "harbor-registryctl"
    database    = "harbor-db"
    redis       = "harbor-valkey"
    trivy       = "harbor-trivy-adapter"
  }
  harbor_image = {
    for k, name in local.harbor_images : k => {
      repository = var.images[name].repository
      tag        = "${var.images[name].tag}@${var.images[name].digest}"
    }
  }
  harbor_pods = { "app" = "harbor" }
}

variable "harbor_database_password" {
  description = "Password of Harbor's internal database, read by the deployer from its Secret harbor/harbor-database. Ephemeral: never in the plan or the state."
  type        = string
  ephemeral   = true
  sensitive   = true
  default     = ""
}

module "harbor_namespace" {
  source           = "../modules/namespace"
  name             = "harbor"
  component        = "harbor"
  stage            = local.stage
  allow_apiserver  = true
  server_addresses = var.server_addresses
  ingress_rules = [
    {
      name      = "allow-harbor-components"
      ports     = [{ port = 8080 }, { port = 8443 }, { port = 5000 }, { port = 5001 }, { port = 5443 }, { port = 5432 }, { port = 6379 }, { port = 8001 }]
      from_pods = local.harbor_pods
    },
    {
      # In-cluster registry clients reach core at its Service (the cluster
      # resolver answers harbor.<zone> with it), not through the gateway.
      name            = "allow-registry-clients"
      pod_labels      = { "app" = "harbor", "component" = "core" }
      ports           = [{ port = 8443 }]
      from_namespaces = ["kyverno", "officina-handshake", "officina-workflows"]
    },
  ]
  egress_rules = [
    {
      name    = "allow-harbor-components-egress"
      ports   = [{ port = 8080 }, { port = 8443 }, { port = 5000 }, { port = 5001 }, { port = 5443 }, { port = 5432 }, { port = 6379 }, { port = 8001 }]
      to_pods = local.harbor_pods
    },
    {
      # The audit log, forwarded to the audit collector's syslog input.
      name          = "allow-audit-collector"
      ports         = [{ port = 5514 }]
      to_namespaces = ["officina-audit-collector"]
    },
    {
      # Trivy downloads its vulnerability database.
      name       = "allow-trivy-database"
      pod_labels = { "component" = "trivy" }
      ports      = [{ port = 443 }]
      to_cidrs   = ["0.0.0.0/0"]
    },
  ]
}

# Harbor serves TLS itself: in-cluster clients reach it at its Service, since
# Cilium's Gateway refuses requests from inside the cluster. The lab-CA
# certificates of its components exist before Harbor, and the gateway
# re-encrypts to core and portal.
resource "helm_release" "harbor_tls" {
  name      = "harbor-tls"
  namespace = module.harbor_namespace.name
  chart     = "${path.module}/charts/harbor-tls"
  replace   = true # a rerun installs over a release whose install failed
  values = [yamlencode({
    dnsZone          = var.dns_zone
    release          = "officina-harbor"
    issuer           = "officina-lab-ca"
    labCACertificate = var.lab_ca_certificate
  })]
}

resource "helm_release" "harbor" {
  name      = "officina-harbor"
  namespace = module.harbor_namespace.name
  chart     = "${var.chart_archives}/harbor/chart.tgz"
  replace   = true # a rerun installs over a release whose install failed
  wait      = true
  timeout   = 1200

  values = [
    file("${path.module}/values/harbor.yaml"),
    yamlencode({
      externalURL = "https://harbor.${var.dns_zone}"
      # Every component serves TLS with its lab-CA certificate (harbor-tls).
      internalTLS = {
        enabled    = true
        certSource = "secret"
        core       = { secretName = "officina-harbor-core-tls" }
        jobservice = { secretName = "officina-harbor-jobservice-tls" }
        registry   = { secretName = "officina-harbor-registry-tls" }
        portal     = { secretName = "officina-harbor-portal-tls" }
        trivy      = { secretName = "officina-harbor-trivy-tls" }
      }
      expose = {
        route = {
          parentRefs = [{ name = "officina", namespace = "officina-gateway", sectionName = "https" }]
          hosts      = ["harbor.${var.dns_zone}"]
        }
      }
      portal     = { image = local.harbor_image.portal }
      core       = { image = local.harbor_image.core }
      jobservice = { image = local.harbor_image.jobservice }
      registry   = { registry = { image = local.harbor_image.registry }, controller = { image = local.harbor_image.registryctl } }
      database   = { internal = { image = local.harbor_image.database } }
      redis      = { internal = { image = local.harbor_image.redis } }
      trivy      = { image = local.harbor_image.trivy }
    }),
    # The lab profile's values for this release, last.
    lookup(var.component_values, "harbor", "{}"),
  ]

  set_wo = [{
    name  = "database.internal.password"
    value = var.harbor_database_password
  }]
  set_wo_revision = 1

  postrender = {
    binary_path = var.postrender_binary
    args        = ["postrender", "inventory:stage3:harbor"]
  }

  depends_on = [helm_release.harbor_tls]
}

# The gateway's traffic to Harbor's portal and core, and the refused local
# sign-in (a more specific route without a backend).
resource "helm_release" "harbor_route" {
  name      = "harbor-route"
  namespace = module.harbor_namespace.name
  chart     = "${path.module}/charts/route"
  replace   = true # a rerun installs over a release whose install failed
  values = [yamlencode({
    host           = "harbor"
    dnsZone        = var.dns_zone
    defaultBackend = false
    port           = 443
    podPort        = 8443 # core and portal serve TLS (internal TLS)
    podLabels      = local.harbor_pods
    blockedPaths = [
      { path = "/account/sign-in" },
      { path = "/c/login", method = "POST" },
    ]
  })]
  depends_on = [helm_release.harbor]
}
