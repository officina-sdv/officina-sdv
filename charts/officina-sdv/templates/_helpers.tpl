{{- /*
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
*/ -}}

{{- /*
The sync waves of the platform, in this order. Argo CD starts a wave only
when every Application of the previous wave is healthy.
*/ -}}
{{- define "officina.wave" -}}
{{- $waves := dict "namespaces" 0 "secrets" 1 "databases" 2 "identity" 3 "tools" 4 "clients" 5 "api" 6 -}}
{{- if not (hasKey $waves .) }}{{ fail (printf "unknown wave %q" .) }}{{ end -}}
{{- index $waves . -}}
{{- end -}}

{{- /*
The bootstrap exception list, read once and passed to the charts that
render from it.
*/ -}}
{{- define "officina.bootstrapExceptions" -}}
{{- .Files.Get "bootstrap-exceptions.yaml" | fromYaml | toJson -}}
{{- end -}}

{{- /*
The handshake image values both handshake Applications receive: the locked
digest and, when the deployer supplies it, the repository path the image is
mirrored to.
*/ -}}
{{- define "officina.handshakeImage" -}}
image:
  digest: {{ .Values.handshake.image.digest | toJson }}
  {{- with .Values.handshake.image.path }}
  path: {{ . | toJson }}
  {{- end }}
{{- end -}}

{{- /*
The port of the S3 store's Service inside the cluster, declared once in
this chart's values.
*/ -}}
{{- define "officina.s3Port" -}}
{{- required "objectStore.port is required" .Values.objectStore.port | int -}}
{{- end -}}

{{- /*
The lab values every platform chart receives. global reaches the charts'
dependencies as well, whose settings name the S3 store's port. The gateway
pods' port is for the network policies, which select pods.
*/ -}}
{{- define "officina.labValues" -}}
global:
  objectStore:
    port: {{ include "officina.s3Port" . }}
    gatewayPodPort: {{ required "objectStore.gatewayPodPort is required" .Values.objectStore.gatewayPodPort | int }}
lab:
  {{- toYaml .Values.lab | nindent 2 }}
ingress:
  {{- toYaml .Values.ingress | nindent 2 }}
platform:
  {{- toYaml .Values.platform | nindent 2 }}
conformance:
  enabled: {{ .Values.conformance.enabled }}
readiness:
  {{- toYaml .Values.readiness | nindent 2 }}
{{- end -}}

{{- /*
officina.application renders one Application of a platform chart.
Arguments (dict): root, name, wave (a wave name), chart (directory below
charts/platform), namespace (destination), values (extra values, a YAML
string), empty (true for a marker without a chart), serverSideApply (true
when the chart creates objects too large for client-side apply). The lab profile's
component values for the chart (components.<chart>) are merged over the
chart's values last: maps merge, scalars and lists replace.
*/ -}}
{{- define "officina.application" -}}
{{- $root := .root -}}
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: {{ .name }}
  namespace: {{ $root.Values.argocd.namespace }}
  annotations:
    argocd.argoproj.io/sync-wave: {{ include "officina.wave" .wave | quote }}
  labels:
    officina-sdv.github.io/wave: {{ .wave }}
  finalizers:
    - resources-finalizer.argocd.argoproj.io
spec:
  project: {{ $root.Values.argocd.project }}
  source:
    repoURL: {{ $root.Values.git.url | quote }}
    targetRevision: {{ $root.Values.git.revision | quote }}
    {{- if .empty }}
    # A directory without manifests: the Application has no components.
    # No directory settings: Argo CD removes a section that only holds
    # defaults, and the Application would then differ from this one.
    path: charts/officina-sdv/wave-marker
    {{- else }}
    path: charts/platform/{{ .chart }}
    helm:
      valuesObject:
        {{- $components := index ($root.Values.components | default dict) .chart | default dict }}
        {{- if $components }}
        {{- $vals := fromYaml (include "officina.labValues" $root) }}
        {{- with .values }}{{ $vals = mergeOverwrite $vals (fromYaml .) }}{{ end }}
        {{- $vals = mergeOverwrite $vals (deepCopy $components) }}
        {{- toYaml $vals | nindent 8 }}
        {{- else }}
        {{- include "officina.labValues" $root | nindent 8 }}
        {{- with .values }}
        {{- . | nindent 8 }}
        {{- end }}
        {{- end }}
    {{- end }}
  destination:
    server: https://kubernetes.default.svc
    namespace: {{ .namespace | default $root.Values.argocd.namespace }}
  {{- with .ignoreDifferences }}
  ignoreDifferences:
    {{- . | nindent 4 }}
  {{- end }}
  syncPolicy:
    automated:
      prune: true
      selfHeal: true
    {{- if or .ignoreDifferences .serverSideApply }}
    syncOptions:
      {{- if .ignoreDifferences }}
      - RespectIgnoreDifferences=true
      {{- end }}
      {{- if .serverSideApply }}
      # Objects larger than the 256 KiB annotation that client-side apply
      # writes (the chart's largest CRDs).
      - ServerSideApply=true
      {{- end }}
    {{- end }}
    retry:
      limit: 10
      backoff:
        duration: 30s
        factor: 2
        maxDuration: 10m
{{- end -}}
