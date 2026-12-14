# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# A namespace of a deployer stage, created in one step with its Pod Security
# label and its NetworkPolicies: default deny for ingress and egress, DNS to
# CoreDNS, optionally the Kubernetes API, and the explicit allow rules of the
# caller. Every namespace carries the deployer's inventory labels.

terraform {
  required_providers {
    helm = {
      source  = "hashicorp/helm"
      version = "3.3.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "3.4.0"
    }
  }
}

variable "name" {
  description = "Namespace name."
  type        = string
}

variable "component" {
  description = "Component installed in the namespace (inventory label)."
  type        = string
}

variable "stage" {
  description = "Deployer stage that owns the namespace (inventory label)."
  type        = string
}

variable "existing" {
  description = "The namespace exists already (created earlier with the same labels); only its labels are enforced."
  type        = bool
  default     = false
}

variable "pod_security" {
  description = "Pod Security level enforced on the namespace."
  type        = string
  default     = "restricted"
  validation {
    condition     = contains(["restricted", "baseline", "privileged"], var.pod_security)
    error_message = "pod_security must be restricted, baseline or privileged."
  }
}

variable "allow_apiserver" {
  description = "Allow egress to the Kubernetes API (a Cilium policy naming the kube-apiserver entity, port 6443)."
  type        = bool
  default     = false
}

variable "server_addresses" {
  description = "Addresses of the lab servers (kubelet and host-network callers in the caller's rules)."
  type        = list(string)
  default     = []
}

variable "ingress_rules" {
  description = "Allowed ingress: each rule names ports and sources (namespaces, pod labels in this namespace, or CIDRs)."
  type = list(object({
    name            = string
    pod_labels      = optional(map(string), {})
    ports           = list(object({ port = number, protocol = optional(string, "TCP") }))
    from_namespaces = optional(list(string), [])
    from_pods       = optional(map(string))
    from_cidrs      = optional(list(string), [])
  }))
  default = []
}

variable "egress_rules" {
  description = "Allowed egress: each rule names ports and destinations (namespaces, pod labels in this namespace, or CIDRs)."
  type = list(object({
    name          = string
    pod_labels    = optional(map(string), {})
    ports         = list(object({ port = number, protocol = optional(string, "TCP") }))
    to_namespaces = optional(list(string), [])
    to_pods       = optional(map(string))
    to_cidrs      = optional(list(string), [])
  }))
  default = []
}

locals {
  labels = {
    "pod-security.kubernetes.io/enforce"         = var.pod_security
    "pod-security.kubernetes.io/enforce-version" = "latest"
    "pod-security.kubernetes.io/audit"           = var.pod_security
    "pod-security.kubernetes.io/warn"            = var.pod_security
    "officina-sdv.github.io/installed-by"        = "officina-bootloader"
    "officina-sdv.github.io/stage"               = var.stage
    "officina-sdv.github.io/component"           = var.component
  }
}

# The Kubernetes API by Cilium's kube-apiserver entity: with the kube-proxy
# replacement the Service address is translated before policy, and address
# rules do not select the API server's node addresses. A local chart, so
# that OpenTofu plans it without reading the Cilium CRDs.
resource "helm_release" "apiserver_egress" {
  count     = var.allow_apiserver ? 1 : 0
  name      = "allow-apiserver-egress"
  namespace = local.namespace
  chart     = "${path.module}/charts/apiserver-egress"
  replace   = true # a rerun installs over a release whose install failed
}

resource "kubernetes_namespace_v1" "this" {
  count = var.existing ? 0 : 1
  metadata {
    name   = var.name
    labels = local.labels
  }
}

resource "kubernetes_labels" "existing" {
  count       = var.existing ? 1 : 0
  api_version = "v1"
  kind        = "Namespace"
  metadata {
    name = var.name
  }
  labels        = local.labels
  field_manager = "officina-bootloader"
  force         = true
}

locals {
  namespace = var.existing ? kubernetes_labels.existing[0].metadata[0].name : kubernetes_namespace_v1.this[0].metadata[0].name
}

resource "kubernetes_network_policy_v1" "default_deny" {
  metadata {
    name      = "default-deny"
    namespace = local.namespace
  }
  spec {
    pod_selector {}
    policy_types = ["Ingress", "Egress"]
  }
}

resource "kubernetes_network_policy_v1" "dns" {
  metadata {
    name      = "allow-dns-egress"
    namespace = local.namespace
  }
  spec {
    pod_selector {}
    policy_types = ["Egress"]
    egress {
      to {
        namespace_selector {
          match_labels = { "kubernetes.io/metadata.name" = "kube-system" }
        }
        pod_selector {
          match_labels = { "k8s-app" = "kube-dns" }
        }
      }
      ports {
        port     = "53"
        protocol = "UDP"
      }
      ports {
        port     = "53"
        protocol = "TCP"
      }
    }
  }
}

resource "kubernetes_network_policy_v1" "ingress" {
  for_each = { for r in var.ingress_rules : r.name => r }
  metadata {
    name      = each.key
    namespace = local.namespace
  }
  spec {
    pod_selector {
      match_labels = each.value.pod_labels
    }
    policy_types = ["Ingress"]
    ingress {
      dynamic "from" {
        for_each = each.value.from_namespaces
        content {
          namespace_selector {
            match_labels = { "kubernetes.io/metadata.name" = from.value }
          }
        }
      }
      dynamic "from" {
        for_each = each.value.from_pods == null ? [] : [each.value.from_pods]
        content {
          pod_selector {
            match_labels = from.value
          }
        }
      }
      dynamic "from" {
        for_each = each.value.from_cidrs
        content {
          ip_block {
            cidr = from.value
          }
        }
      }
      dynamic "ports" {
        for_each = each.value.ports
        content {
          port     = tostring(ports.value.port)
          protocol = ports.value.protocol
        }
      }
    }
  }
}

resource "kubernetes_network_policy_v1" "egress" {
  for_each = { for r in var.egress_rules : r.name => r }
  metadata {
    name      = each.key
    namespace = local.namespace
  }
  spec {
    pod_selector {
      match_labels = each.value.pod_labels
    }
    policy_types = ["Egress"]
    egress {
      dynamic "to" {
        for_each = each.value.to_namespaces
        content {
          namespace_selector {
            match_labels = { "kubernetes.io/metadata.name" = to.value }
          }
        }
      }
      dynamic "to" {
        for_each = each.value.to_pods == null ? [] : [each.value.to_pods]
        content {
          pod_selector {
            match_labels = to.value
          }
        }
      }
      dynamic "to" {
        for_each = each.value.to_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }
      dynamic "ports" {
        for_each = each.value.ports
        content {
          port     = tostring(ports.value.port)
          protocol = ports.value.protocol
        }
      }
    }
  }
}

output "name" {
  description = "Namespace name, known once the namespace and its policies exist."
  value       = local.namespace
  depends_on  = [kubernetes_network_policy_v1.default_deny, helm_release.apiserver_egress]
}
