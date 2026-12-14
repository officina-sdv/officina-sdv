{{- /*
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
*/ -}}
{{- if not (hasPrefix "officina-readiness-order-" .Release.Namespace) }}
{{- fail "the ordering fixture requires its own officina-readiness-order- namespace" }}
{{- end }}
{{- if gt (len .Release.Namespace) 50 }}{{ fail "fixture namespace is too long" }}{{ end }}
{{- if not (regexMatch "^[^@ ]+@sha256:[a-f0-9]{64}$" .Values.guardImage) }}
{{- fail "guardImage must be the reviewed local image by digest" }}
{{- end }}
{{- if empty .Values.observerConfig }}{{ fail "observerConfig must bind the intended read-only target" }}{{ end }}
{{- $name := .Release.Namespace }}
apiVersion: v1
kind: ServiceAccount
metadata:
  name: ceph-guard
  namespace: {{ .Release.Namespace }}
  annotations:
    argocd.argoproj.io/hook: PreSync
    argocd.argoproj.io/sync-wave: "-2"
    argocd.argoproj.io/hook-delete-policy: BeforeHookCreation
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: ceph-guard-config
  namespace: {{ .Release.Namespace }}
  annotations:
    argocd.argoproj.io/hook: PreSync
    argocd.argoproj.io/sync-wave: "-2"
    argocd.argoproj.io/hook-delete-policy: BeforeHookCreation
data:
  config.json: {{ .Values.observerConfig | toJson | quote }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: {{ $name }}
  namespace: rook-ceph
  annotations:
    argocd.argoproj.io/hook: PreSync
    argocd.argoproj.io/sync-wave: "-2"
    argocd.argoproj.io/hook-delete-policy: BeforeHookCreation
rules:
  - apiGroups: [ceph.rook.io]
    resources: [cephclusters]
    resourceNames: [rook-ceph]
    verbs: [get]
  - apiGroups: [ceph.rook.io]
    resources: [cephobjectstores]
    resourceNames: [{{ required "policy.Store is required" .Values.observerConfig.policy.Store | quote }}]
    verbs: [get]
  # RBAC permits namespace-wide Deployment listing; the client bounds and filters it.
  - apiGroups: [apps]
    resources: [deployments]
    verbs: [list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: {{ $name }}
  namespace: rook-ceph
  annotations:
    argocd.argoproj.io/hook: PreSync
    argocd.argoproj.io/sync-wave: "-2"
    argocd.argoproj.io/hook-delete-policy: BeforeHookCreation
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: {{ $name }}
subjects:
  - kind: ServiceAccount
    name: ceph-guard
    namespace: {{ .Release.Namespace }}
---
apiVersion: batch/v1
kind: Job
metadata:
  name: ceph-fresh-guard
  namespace: {{ .Release.Namespace }}
  annotations:
    argocd.argoproj.io/hook: PreSync
    argocd.argoproj.io/sync-wave: "-1"
    argocd.argoproj.io/hook-delete-policy: BeforeHookCreation
spec:
  backoffLimit: 0
  activeDeadlineSeconds: 30
  template:
    metadata:
      labels:
        app: ceph-fresh-guard
    spec:
      serviceAccountName: ceph-guard
      restartPolicy: Never
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: guard
          image: {{ .Values.guardImage | quote }}
          args: [ceph-guard]
          securityContext:
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop: [ALL]
          resources:
            requests: {cpu: 100m, memory: 128Mi}
            limits: {cpu: 500m, memory: 512Mi}
          volumeMounts:
            - name: config
              mountPath: /etc/officina-readiness
              readOnly: true
      volumes:
        - name: config
          configMap:
            name: ceph-guard-config
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: after-ceph-guard
  namespace: {{ .Release.Namespace }}
  annotations:
    argocd.argoproj.io/sync-wave: "0"
data:
  marker: {{ .Values.sentinel | quote }}
