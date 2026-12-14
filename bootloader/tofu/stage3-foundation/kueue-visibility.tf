# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Kueue's visibility API server delegates authentication to the API server:
# it reads the extension-apiserver-authentication ConfigMap in kube-system
# through the built-in Role extension-apiserver-authentication-reader. The
# workflows chart cannot create that RoleBinding, because kube-system is not
# a destination of the platform's AppProject, so stage 3 creates it together
# with the GitOps releases. The service account is created by the wave-4
# Application kueue.

resource "kubernetes_role_binding_v1" "kueue_visibility_auth_reader" {
  count = var.install_gitops ? 1 : 0
  metadata {
    name      = "kueue-visibility-server-auth-reader"
    namespace = "kube-system"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = "extension-apiserver-authentication-reader"
  }
  subject {
    kind      = "ServiceAccount"
    name      = "kueue-controller-manager"
    namespace = "kueue-system"
  }
}
