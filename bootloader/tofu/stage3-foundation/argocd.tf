# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Argo CD v3.5.6 in namespace argocd from signed mirror references, with
# ClusterRole officina-argocd-controller instead of cluster-admin, the chart's
# Redis running the locked Valkey image, and an HTTPRoute for argocd.<zone>.
# Argo CD's repository server may leave the cluster only towards the Git host.

locals {
  argocd_readiness_rules = yamldecode(file("${path.module}/values/argocd-clusterrole-readiness.yaml")).rules
  argocd_clusterrole     = yamldecode(file("${path.module}/values/argocd-clusterrole.yaml"))
  # The conformance-only rules exist only on test labs.
  argocd_conformance_rules = yamldecode(file("${path.module}/values/argocd-clusterrole-conformance.yaml")).rules
  # Rules that only the lab's profile renders (empty: profiles change values only).
  argocd_profile_rules = yamldecode(file("${path.module}/values/argocd-clusterrole-profile-${var.profile}.yaml")).rules
  # Read-only: the kinds Argo CD computes health from, and its own
  # Applications and AppProjects, which its cache lists at cluster scope.
  argocd_read_rules       = yamldecode(file("${path.module}/values/argocd-clusterrole-read.yaml")).rules
  argocd_controller_rules = concat(local.argocd_clusterrole.rules, var.conformance_enabled ? local.argocd_conformance_rules : [], local.argocd_profile_rules, local.argocd_read_rules, var.ceph_readiness.enabled ? local.argocd_readiness_rules : [])
  # Argo CD watches only the kinds its ClusterRole grants: the watch list is
  # generated from the same files (make argocd-inclusions), section by
  # section, and combined under the same conditions as the rules.
  argocd_inclusions = yamldecode(file("${path.module}/values/argocd-resource-inclusions.yaml"))
  argocd_watch = [for e in concat(
    local.argocd_inclusions.base,
    var.conformance_enabled ? local.argocd_inclusions.conformance : [],
    local.argocd_inclusions["profile-${var.profile}"],
    local.argocd_inclusions.read,
    var.ceph_readiness.enabled ? local.argocd_inclusions.readiness : [],
  ) : { apiGroups = e.apiGroups, kinds = e.kinds, clusters = ["*"] }]
  # A Git host in the lab's zone (a test lab's own Git server) has a
  # certificate from the lab CA: Argo CD trusts the lab CA for that host
  # only. Any other Git host keeps the system roots. No Git credential.
  git_host         = lower(regex("^[a-z]+://([^/:@]+)", var.git_url)[0])
  argocd_git_trust = { for h in(endswith(local.git_host, ".${var.dns_zone}") ? [local.git_host] : []) : h => var.lab_ca_certificate }
  # Argo CD applies those certificates only to repositories it knows: the
  # same Git host gets a repository entry, without any credential.
  argocd_git_repository = {
    for h in(endswith(local.git_host, ".${var.dns_zone}") ? [local.git_host] : []) : "officina-sdv" => {
      name = "officina-sdv"
      type = "git"
      url  = var.git_url
    }
  }
  argocd_image = var.install_gitops ? var.images["argocd-image"] : { repository = "", digest = "", tag = "" }
  argocd_redis = var.install_gitops ? var.images["argocd-redis"] : { repository = "", digest = "", tag = "" }
  # The server shows resources but never changes or reads Secrets: the same
  # kinds as the controller, read-only.
  argocd_server_rules = [for r in local.argocd_controller_rules : {
    apiGroups = r.apiGroups, resources = r.resources, verbs = ["get", "list", "watch"]
  }]
}

# The namespace exists before Argo CD: the deployer creates Argo CD's server
# key Secret in it first.
module "argocd_namespace" {
  source           = "../modules/namespace"
  name             = "argocd"
  component        = "argocd"
  stage            = local.stage
  allow_apiserver  = true
  server_addresses = var.server_addresses
  ingress_rules = [{
    name      = "allow-argocd-components"
    ports     = [{ port = 6379 }, { port = 8080 }, { port = 8081 }, { port = 8082 }, { port = 8083 }, { port = 8084 }]
    from_pods = {}
  }]
  egress_rules = [
    {
      name    = "allow-argocd-components-egress"
      ports   = [{ port = 6379 }, { port = 8080 }, { port = 8081 }, { port = 8082 }, { port = 8083 }, { port = 8084 }]
      to_pods = {}
    },
    {
      name       = "allow-git-host"
      pod_labels = { "app.kubernetes.io/name" = "argocd-repo-server" }
      ports      = [{ port = 443 }]
      to_cidrs   = var.git_host_cidrs
    },
  ]
}

resource "kubernetes_cluster_role_v1" "argocd_controller" {
  count = var.install_gitops ? 1 : 0
  metadata {
    name = local.argocd_clusterrole.metadata.name
  }
  dynamic "rule" {
    for_each = local.argocd_controller_rules
    content {
      api_groups = rule.value.apiGroups
      resources  = rule.value.resources
      verbs      = rule.value.verbs
    }
  }
}

resource "kubernetes_cluster_role_binding_v1" "argocd_controller" {
  count = var.install_gitops ? 1 : 0
  metadata {
    name = local.argocd_clusterrole.metadata.name
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role_v1.argocd_controller[0].metadata[0].name
  }
  subject {
    kind      = "ServiceAccount"
    name      = "argocd-application-controller"
    namespace = module.argocd_namespace.name
  }
}

resource "helm_release" "argocd" {
  count     = var.install_gitops ? 1 : 0
  name      = "argocd"
  namespace = module.argocd_namespace.name
  chart     = "${var.chart_archives}/argo-cd/chart.tgz"
  replace   = true # a rerun installs over a release whose install failed
  wait      = true
  timeout   = 900

  values = [
    file("${path.module}/values/argocd.yaml"),
    yamlencode({
      global = {
        domain = "argocd.${var.dns_zone}"
        image  = { repository = local.argocd_image.repository, tag = "${local.argocd_image.tag}@${local.argocd_image.digest}" }
      }
      configs = {
        cm = merge({
          url                   = "https://argocd.${var.dns_zone}"
          "resource.inclusions" = yamlencode(local.argocd_watch)
          # Sign-in only through the identity provider: the public client
          # argocd with PKCE and no client secret; the groups claim carries
          # the platform roles. The identity provider's certificate chains
          # to the lab CA.
          "oidc.config" = yamlencode({
            name                     = "Officina SDV"
            issuer                   = "https://keycloak.${var.dns_zone}/realms/officina"
            clientID                 = "argocd"
            enablePKCEAuthentication = true
            requestedScopes          = ["openid", "profile", "email", "groups"]
            rootCA                   = var.lab_ca_certificate
          })
          }, var.ceph_readiness.enabled ? {
          "resource.customizations.health.ceph.rook.io_CephCluster" = file("${path.module}/values/ceph-health.lua")
        } : {})
        tls          = { certificates = local.argocd_git_trust }
        repositories = local.argocd_git_repository
      }
      redis = {
        image = { repository = local.argocd_redis.repository, tag = "${local.argocd_redis.tag}@${local.argocd_redis.digest}" }
      }
      server = {
        clusterRoleRules = { enabled = true, rules = local.argocd_server_rules }
      }
    }),
    # The lab profile's values for this release, last.
    lookup(var.component_values, "argocd", "{}"),
  ]

  postrender = {
    binary_path = var.postrender_binary
    args        = ["postrender", "inventory:stage3:argocd"]
  }

  depends_on = [kubernetes_cluster_role_binding_v1.argocd_controller]
}

resource "helm_release" "argocd_route" {
  count     = var.install_gitops ? 1 : 0
  name      = "argocd-route"
  namespace = module.argocd_namespace.name
  chart     = "${path.module}/charts/route"
  replace   = true # a rerun installs over a release whose install failed
  values = [yamlencode({
    host      = "argocd"
    dnsZone   = var.dns_zone
    service   = "argocd-server"
    port      = 80
    podPort   = 8080
    podLabels = { "app.kubernetes.io/name" = "argocd-server" }
  })]
  depends_on = [helm_release.argocd]
}
