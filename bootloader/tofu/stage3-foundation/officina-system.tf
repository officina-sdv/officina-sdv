# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# officina-system, applied first in stage 3: the namespace's Pod Security
# labels (the namespace itself is created with them at stage 1, because the
# run Lease and the state of stage 2 live in it), its default-deny and allow
# NetworkPolicies, the deployer's service account, and the Roles on the run
# Lease, the OpenTofu state and its locks, and the deployer's ConfigMaps.
# Every Role is bound to the deployer group officina:deployer only.

locals {
  stage          = "stage3"
  deployer_group = "officina:deployer"
  image          = { for k, v in var.images : k => "${v.repository}@${v.digest}" }

  restricted_container = {
    allowPrivilegeEscalation = false
    readOnlyRootFilesystem   = true
    runAsNonRoot             = true
    capabilities             = { drop = ["ALL"] }
    seccompProfile           = { type = "RuntimeDefault" }
  }
  restricted_pod = {
    runAsNonRoot   = true
    seccompProfile = { type = "RuntimeDefault" }
  }

  # Roles in officina-system: name => rules.
  system_roles = {
    "officina-bootloader-run-lock" = [
      # create cannot be limited by name; the binding limits who may.
      { api_groups = ["coordination.k8s.io"], resources = ["leases"], resource_names = [], verbs = ["create"] },
      { api_groups = ["coordination.k8s.io"], resources = ["leases"], resource_names = ["officina-bootloader-run"], verbs = ["get", "update", "delete"] },
    ]
    "officina-bootloader-tofu-state" = [
      { api_groups = [""], resources = ["secrets"], resource_names = [], verbs = ["create", "list"] },
      { api_groups = [""], resources = ["secrets"], resource_names = ["tfstate-default-stage2", "tfstate-default-stage3"], verbs = ["get", "update", "patch", "delete"] },
      { api_groups = ["coordination.k8s.io"], resources = ["leases"], resource_names = ["lock-tfstate-default-stage2", "lock-tfstate-default-stage3"], verbs = ["get", "update", "patch", "delete"] },
    ]
    "officina-bootloader-configmaps" = [
      { api_groups = [""], resources = ["configmaps"], resource_names = [], verbs = ["create"] },
      { api_groups = [""], resources = ["configmaps"], resource_names = ["platform-signing-key", "break-glass-alerts", "first-install-handover"], verbs = ["get", "update", "patch"] },
      { api_groups = [""], resources = ["events"], resource_names = [], verbs = ["create"] },
    ]
  }
}

module "officina_system" {
  source           = "../modules/namespace"
  name             = "officina-system"
  existing         = true
  component        = "officina-system"
  stage            = local.stage
  allow_apiserver  = true
  server_addresses = var.server_addresses
}

resource "kubernetes_service_account_v1" "officina_bootloader" {
  metadata {
    name      = "officina-bootloader"
    namespace = module.officina_system.name
  }
  automount_service_account_token = false
}

resource "kubernetes_role_v1" "system" {
  for_each = local.system_roles
  metadata {
    name      = each.key
    namespace = module.officina_system.name
  }
  dynamic "rule" {
    for_each = each.value
    content {
      api_groups     = rule.value.api_groups
      resources      = rule.value.resources
      resource_names = rule.value.resource_names
      verbs          = rule.value.verbs
    }
  }
}

resource "kubernetes_role_binding_v1" "system" {
  for_each = local.system_roles
  metadata {
    name      = each.key
    namespace = module.officina_system.name
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role_v1.system[each.key].metadata[0].name
  }
  subject {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Group"
    name      = local.deployer_group
  }
}
