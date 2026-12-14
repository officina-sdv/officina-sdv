# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# OpenBao 2.7.2 (chart 0.30.6) in namespace openbao, with the audit sidecar
# of charts/platform/audit/openbao-sidecar-values.yaml and an HTTPRoute for
# bao.<zone>.

locals {
  openbao_labels = { "app.kubernetes.io/name" = "openbao", "component" = "server" }
  sidecar        = yamldecode(file("${var.platform_charts}/platform/audit/openbao-sidecar-values.yaml"))
  openbao_image  = var.images["openbao-image"]
  # The audit collector's ports, from the one declaration in its chart: the
  # collector's own policy and this namespace's egress rule read the same
  # values.
  audit_ports = yamldecode(file("${var.platform_charts}/platform/audit/values.yaml")).ports
}

module "openbao_namespace" {
  source           = "../modules/namespace"
  name             = "openbao"
  component        = "openbao"
  stage            = local.stage
  allow_apiserver  = true
  server_addresses = var.server_addresses
  ingress_rules = [
    {
      name            = "allow-clients"
      pod_labels      = local.openbao_labels
      ports           = [{ port = 8200 }]
      from_namespaces = ["external-secrets", "officina-handshake"]
    },
    {
      name       = "allow-raft-peers"
      pod_labels = local.openbao_labels
      ports      = [{ port = 8200 }, { port = 8201 }]
      from_pods  = local.openbao_labels
    },
    {
      # The deployer reaches OpenBao through the API server's pod proxy
      # (before init no Service routes to it).
      name       = "allow-apiserver-proxy"
      pod_labels = local.openbao_labels
      ports      = [{ port = 8200 }]
      from_cidrs = [for a in var.server_addresses : "${a}/32"]
    },
  ]
  egress_rules = [
    {
      name       = "allow-raft-peers-egress"
      pod_labels = local.openbao_labels
      ports      = [{ port = 8200 }, { port = 8201 }]
      to_pods    = local.openbao_labels
    },
    {
      # Both audit devices: the http device posts to the collector, and the
      # sidecar forwards the file device. A port missing here is dropped,
      # not refused, and OpenBao then holds every request until the http
      # device gives up.
      name          = "allow-audit-collector"
      pod_labels    = local.openbao_labels
      ports         = [{ port = local.audit_ports.secretStore }, { port = local.audit_ports.forward }]
      to_namespaces = ["officina-audit-collector"]
    },
  ]
}

resource "helm_release" "openbao" {
  name      = "openbao"
  namespace = module.openbao_namespace.name
  chart     = "${var.chart_archives}/openbao/chart.tgz"
  replace   = true # a rerun installs over a release whose install failed
  wait      = false # pods stay unready until the deployer initialises OpenBao
  timeout   = 900

  values = [
    file("${path.module}/values/openbao.yaml"),
    yamlencode({
      server = {
        image = {
          registry   = split("/", local.openbao_image.repository)[0]
          repository = join("/", slice(split("/", local.openbao_image.repository), 1, length(split("/", local.openbao_image.repository))))
          tag        = "${local.openbao_image.tag}@${local.openbao_image.digest}"
        }
        extraContainers = [for c in local.sidecar.server.extraContainers : merge(c, { image = local.image["fluent-bit-image"] })]
      }
      # The lab CA certificate the server container mounts (values/openbao.yaml):
      # the http audit device verifies the audit collector's certificate with it.
      # An object of this release, so that it exists when the pods start.
      extraObjects = [
        {
          apiVersion = "v1"
          kind       = "ConfigMap"
          metadata = {
            name      = "lab-ca"
            namespace = module.openbao_namespace.name
          }
          data = { "ca.crt" = var.lab_ca_certificate }
        },
      ]
    }),
    # The lab profile's values for this release, last.
    lookup(var.component_values, "openbao", "{}"),
  ]

  postrender = {
    binary_path = var.postrender_binary
    args        = ["postrender", "openbao-unseal", "inventory:stage3:openbao"]
  }
}

resource "helm_release" "openbao_route" {
  name      = "openbao-route"
  namespace = module.openbao_namespace.name
  chart     = "${path.module}/charts/route"
  replace   = true # a rerun installs over a release whose install failed
  values = [yamlencode({
    host      = "bao"
    dnsZone   = var.dns_zone
    service   = "openbao-active"
    port      = 8200
    podLabels = local.openbao_labels
  })]
  depends_on = [helm_release.openbao]
}

# The deployer initialises and configures OpenBao through the API server's
# pod proxy; only the deployer group may use it, only for the OpenBao pods.
# RBAC checks the name as the proxy URL gives it: scheme, pod and port.
resource "kubernetes_role_v1" "openbao_proxy" {
  metadata {
    name      = "officina-bootloader-openbao-proxy"
    namespace = module.openbao_namespace.name
  }
  rule {
    api_groups     = [""]
    resources      = ["pods/proxy"]
    resource_names = ["http:openbao-0:8200", "http:openbao-1:8200", "http:openbao-2:8200"]
    verbs          = ["get", "create", "update", "patch", "delete"]
  }
}

resource "kubernetes_role_binding_v1" "openbao_proxy" {
  metadata {
    name      = "officina-bootloader-openbao-proxy"
    namespace = module.openbao_namespace.name
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role_v1.openbao_proxy.metadata[0].name
  }
  subject {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Group"
    name      = local.deployer_group
  }
}

# smoke.audit reads the free space of the audit volume with df in an OpenBao
# pod, as the deployer's per-run identity: exec only, for the OpenBao pods
# only, for the deployer group only.
resource "kubernetes_role_v1" "openbao_exec" {
  metadata {
    name      = "officina-bootloader-openbao-exec"
    namespace = module.openbao_namespace.name
  }
  rule {
    api_groups     = [""]
    resources      = ["pods/exec"]
    resource_names = ["openbao-0", "openbao-1", "openbao-2"]
    verbs          = ["create"]
  }
}

resource "kubernetes_role_binding_v1" "openbao_exec" {
  metadata {
    name      = "officina-bootloader-openbao-exec"
    namespace = module.openbao_namespace.name
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role_v1.openbao_exec.metadata[0].name
  }
  subject {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Group"
    name      = local.deployer_group
  }
}
