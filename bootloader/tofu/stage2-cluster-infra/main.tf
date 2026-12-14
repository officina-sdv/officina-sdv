# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Stage 2: local-path-provisioner and cert-manager, each in its own namespace
# with its Pod Security label and its NetworkPolicies.

locals {
  local_path_data = "/var/lib/officina/local-path"
  stage           = "stage2"

  image = { for k, v in var.images : k => "${v.repository}@${v.digest}" }

  # Restricted container security context (Pod Security "restricted").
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
}

# ---------------------------------------------------------------------------
# local-path-provisioner v0.0.37
#
# The objects of the locked release manifest (deploy/local-path-storage.yaml),
# with three changes: the provisioner image by digest under a restricted
# security context, the data path on the officina-data partition, and the
# helper image by digest instead of the manifest's untagged busybox. The
# precondition ties these objects to the locked manifest: a different
# manifest (another release) fails the plan.
# ---------------------------------------------------------------------------

module "local_path_namespace" {
  source           = "../modules/namespace"
  name             = "local-path-storage"
  component        = "local-path-provisioner"
  stage            = local.stage
  pod_security     = "privileged" # helper pods use hostPath; the provisioner itself runs under restricted
  allow_apiserver  = true
  server_addresses = var.server_addresses
}

resource "kubernetes_service_account_v1" "local_path" {
  metadata {
    name      = "local-path-provisioner-service-account"
    namespace = module.local_path_namespace.name
  }
  automount_service_account_token = true

  lifecycle {
    precondition {
      condition     = "sha256:${filesha256(var.local_path_manifest)}" == var.local_path_manifest_sha256
      error_message = "The local-path-provisioner manifest does not match the component lock."
    }
  }
}

resource "kubernetes_role_v1" "local_path" {
  metadata {
    name      = "local-path-provisioner-role"
    namespace = module.local_path_namespace.name
  }
  rule {
    api_groups = [""]
    resources  = ["pods"]
    verbs      = ["get", "list", "watch", "create", "patch", "update", "delete"]
  }
}

resource "kubernetes_cluster_role_v1" "local_path" {
  metadata {
    name = "local-path-provisioner-role"
  }
  rule {
    api_groups = [""]
    resources  = ["nodes", "persistentvolumeclaims", "configmaps", "pods", "pods/log"]
    verbs      = ["get", "list", "watch"]
  }
  rule {
    api_groups = [""]
    resources  = ["persistentvolumes"]
    verbs      = ["get", "list", "watch", "create", "patch", "update", "delete"]
  }
  rule {
    api_groups = [""]
    resources  = ["events"]
    verbs      = ["create", "patch"]
  }
  rule {
    api_groups = ["storage.k8s.io"]
    resources  = ["storageclasses"]
    verbs      = ["get", "list", "watch"]
  }
}

resource "kubernetes_role_binding_v1" "local_path" {
  metadata {
    name      = "local-path-provisioner-bind"
    namespace = module.local_path_namespace.name
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role_v1.local_path.metadata[0].name
  }
  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account_v1.local_path.metadata[0].name
    namespace = module.local_path_namespace.name
  }
}

resource "kubernetes_cluster_role_binding_v1" "local_path" {
  metadata {
    name = "local-path-provisioner-bind"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role_v1.local_path.metadata[0].name
  }
  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account_v1.local_path.metadata[0].name
    namespace = module.local_path_namespace.name
  }
}

# The helper-pod ConfigMap names the helper image; stage 3 re-applies this
# stage with the image's signed mirror reference.
resource "kubernetes_config_map_v1" "local_path" {
  metadata {
    name      = "local-path-config"
    namespace = module.local_path_namespace.name
  }
  data = {
    "config.json" = jsonencode({
      nodePathMap = [{ node = "DEFAULT_PATH_FOR_NON_LISTED_NODES", paths = [local.local_path_data] }]
    })
    setup    = "#!/bin/sh\nset -eu\nmkdir -m 0777 -p \"$VOL_DIR\""
    teardown = "#!/bin/sh\nset -eu\nrm -rf \"$VOL_DIR\""
    "helperPod.yaml" = yamlencode({
      apiVersion = "v1"
      kind       = "Pod"
      metadata   = { name = "helper-pod" }
      spec = {
        priorityClassName = "system-node-critical"
        tolerations       = [{ key = "node.kubernetes.io/disk-pressure", operator = "Exists", effect = "NoSchedule" }]
        containers = [{
          name            = "helper-pod"
          image           = var.local_path_helper_image
          imagePullPolicy = "IfNotPresent"
        }]
      }
    })
  }
}

resource "kubernetes_deployment_v1" "local_path" {
  metadata {
    name      = "local-path-provisioner"
    namespace = module.local_path_namespace.name
    labels = {
      app                                   = "local-path-provisioner"
      "officina-sdv.github.io/installed-by" = "officina-bootloader"
      "officina-sdv.github.io/stage"        = local.stage
      "officina-sdv.github.io/component"    = "local-path-provisioner"
    }
  }
  spec {
    replicas = 1
    selector {
      match_labels = { app = "local-path-provisioner" }
    }
    template {
      metadata {
        labels = { app = "local-path-provisioner" }
        annotations = {
          # Roll the provisioner when its configuration changes.
          "officina-sdv.github.io/config-sha256" = sha256(jsonencode(kubernetes_config_map_v1.local_path.data))
        }
      }
      spec {
        service_account_name = kubernetes_service_account_v1.local_path.metadata[0].name
        security_context {
          run_as_non_root = true
          run_as_user     = 65532
          run_as_group    = 65532
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }
        container {
          name              = "local-path-provisioner"
          image             = local.image["local-path-provisioner"]
          image_pull_policy = "IfNotPresent"
          command           = ["local-path-provisioner", "--debug", "start", "--config", "/etc/config/config.json"]
          port {
            name           = "health"
            container_port = 8080
            protocol       = "TCP"
          }
          startup_probe {
            http_get {
              path = "/health"
              port = "health"
            }
            initial_delay_seconds = 5
            period_seconds        = 5
            failure_threshold     = 12
          }
          liveness_probe {
            http_get {
              path = "/health"
              port = "health"
            }
            initial_delay_seconds = 10
            period_seconds        = 10
          }
          readiness_probe {
            http_get {
              path = "/ready"
              port = "health"
            }
            initial_delay_seconds = 5
            period_seconds        = 5
          }
          env {
            name = "POD_NAMESPACE"
            value_from {
              field_ref {
                field_path = "metadata.namespace"
              }
            }
          }
          env {
            name  = "CONFIG_MOUNT_PATH"
            value = "/etc/config/"
          }
          env {
            name  = "HEALTH_PORT"
            value = "8080"
          }
          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            run_as_non_root            = true
            capabilities {
              drop = ["ALL"]
            }
            seccomp_profile {
              type = "RuntimeDefault"
            }
          }
          volume_mount {
            name       = "config-volume"
            mount_path = "/etc/config/"
          }
        }
        volume {
          name = "config-volume"
          config_map {
            name = kubernetes_config_map_v1.local_path.metadata[0].name
          }
        }
      }
    }
  }
}

resource "kubernetes_storage_class_v1" "local_path" {
  metadata {
    name = "local-path"
  }
  storage_provisioner = "rancher.io/local-path"
  volume_binding_mode = "WaitForFirstConsumer"
  reclaim_policy      = "Delete"
}

# ---------------------------------------------------------------------------
# cert-manager v1.21.3
# ---------------------------------------------------------------------------

module "cert_manager_namespace" {
  source           = "../modules/namespace"
  name             = "cert-manager"
  component        = "cert-manager"
  stage            = local.stage
  allow_apiserver  = true
  server_addresses = var.server_addresses
  ingress_rules = [{
    # The API server (host network) calls the admission webhook.
    name       = "allow-webhook-from-apiserver"
    pod_labels = { "app.kubernetes.io/component" = "webhook" }
    ports      = [{ port = 10250 }]
    from_cidrs = [for a in var.server_addresses : "${a}/32"]
  }]
}

resource "helm_release" "cert_manager" {
  name      = "cert-manager"
  namespace = module.cert_manager_namespace.name
  chart     = "${var.chart_archives}/cert-manager/chart.tgz"
  replace   = true # a rerun installs over a release whose install failed
  wait      = true
  timeout   = 600

  values = [yamlencode({
    crds = { enabled = true, keep = true }
    global = {
      leaderElection = { namespace = "cert-manager" }
    }
    image = {
      repository = var.images["cert-manager-controller"].repository
      digest     = var.images["cert-manager-controller"].digest
    }
    replicaCount             = 2
    podDisruptionBudget      = { enabled = true, minAvailable = 1 }
    securityContext          = local.restricted_pod
    containerSecurityContext = local.restricted_container
    prometheus               = { enabled = false }
    webhook = {
      replicaCount = 2
      image = {
        repository = var.images["cert-manager-webhook"].repository
        digest     = var.images["cert-manager-webhook"].digest
      }
      securityContext          = local.restricted_pod
      containerSecurityContext = local.restricted_container
      podDisruptionBudget      = { enabled = true, minAvailable = 1 }
    }
    cainjector = {
      replicaCount = 1
      image = {
        repository = var.images["cert-manager-cainjector"].repository
        digest     = var.images["cert-manager-cainjector"].digest
      }
      securityContext          = local.restricted_pod
      containerSecurityContext = local.restricted_container
    }
    acmesolver = {
      image = {
        repository = var.images["cert-manager-acmesolver"].repository
        digest     = var.images["cert-manager-acmesolver"].digest
      }
    }
    startupapicheck = {
      image = {
        repository = var.images["cert-manager-startupapicheck"].repository
        digest     = var.images["cert-manager-startupapicheck"].digest
      }
      securityContext          = local.restricted_pod
      containerSecurityContext = local.restricted_container
    }
  })]

  postrender = {
    binary_path = var.postrender_binary
    args        = ["postrender", "inventory:stage2:cert-manager"]
  }
}
