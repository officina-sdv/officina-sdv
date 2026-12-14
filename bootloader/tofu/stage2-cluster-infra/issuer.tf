# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# The CA ClusterIssuer. It references the Secret that the deployer creates
# from the mounted CA key through the Kubernetes API; no key material is in
# this configuration or in the state.

resource "helm_release" "issuer" {
  name      = "officina-issuer"
  namespace = module.cert_manager_namespace.name
  chart     = "${path.module}/charts/issuer"
  replace   = true # a rerun installs over a release whose install failed

  values = [yamlencode({
    name         = "officina-lab-ca"
    caSecretName = var.ca_secret_name
  })]

  depends_on = [helm_release.cert_manager]
}
