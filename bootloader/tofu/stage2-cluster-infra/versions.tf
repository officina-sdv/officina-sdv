# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Stage 2: cluster infrastructure. The state is kept by the kubernetes
# backend in officina-system; the deployer passes its short-lived credential
# through KUBE_CONFIG_PATH, which the backend and both providers read.

terraform {
  required_version = "~> 1.13.0"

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

  backend "kubernetes" {
    secret_suffix = "stage2"
    namespace     = "officina-system"
  }
}

provider "kubernetes" {}

provider "helm" {}
